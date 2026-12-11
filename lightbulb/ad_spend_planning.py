"""Ad Spend Golden Loop: learned diminishing returns per channel feeding one exact spend plan under one budget.

The loop for a small business that buys customers in more than one place (a
gym, a dental clinic, a cafe, a salon: search ads, social ads, flyers, a
referral bonus):

1. learn each channel's response curve, new customers per week at each weekly
   spend, with a count :mod:`lightbulb.learning` task trained on weeks where the
   spend was varied on purpose (a spend test: owners spend more when it is
   already busy, so their own history mixes up spend and demand); keep the
   model's errors on held-out weeks and, if you like, a band of refitted curves;
   :func:`spend_response_scenarios` turns the curves and those errors into
   equally likely response tables for every channel at once (each scenario
   replays one past week's errors per planned week for every channel, so a quiet
   week is quiet everywhere, and a bigger spend never brings fewer customers);
2. :func:`plan_ad_spend` chooses one spend level per channel per week from each
   channel's ladder, to maximise the expected value of the customers the front
   desk can take, minus the spend, under ONE budget over the plan, an intake
   capacity per week (sign-ups beyond it are turned away), and an optional
   chance constraint: in at least ``target_probability`` of scenarios the cost
   per new customer stays under ``max_cost_per_customer_cents`` in every week;
3. a person approves the spend; nothing here changes a budget.
   :func:`simulate_ad_spend` scores any spend plan against one response table
   (a scenario, or what actually came), so the plan can be re-made every week
   (rolling horizon) and compared with the incumbent rule
   (:func:`last_month_split`: last month's split, scaled to this budget).

How it differs from ``growth_channel_allocation.build_channel_allocation``:
that function shares a deployable budget in proportion to each channel's
LTV/CAC from a sealed cohort table, with capped shares. It uses average ratios:
no learned response, no diminishing returns, no uncertainty and no intake
capacity. This module does not change or wrap it.

Money is in integer cents and time in whole weeks from this week (week 0).
The solver is SciPy's ``milp`` (HiGHS), installed by
``lightbulb-sdk[workflow-learning]``. Every plan carries the solver status and
``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

__all__ = [
    "AdChannel",
    "AdSpendPlan",
    "last_month_split",
    "plan_ad_spend",
    "simulate_ad_spend",
    "spend_response_scenarios",
]

MAX_CHANNELS = 30
MAX_LEVELS = 60
MAX_WEEKS = 26
MAX_SCENARIOS = 500
MAX_VARIABLES = 200_000
APPROVAL_NOTE = "Proposal for human approval; it does not change any ad budget."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use ad spend planning.") from exc
    return np, Bounds, LinearConstraint, milp, coo_matrix


def _finite(value, name, *, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum}")
    return float(value)


def _whole(value, name, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer of at least {minimum}")
    return value


@dataclass(frozen=True)
class AdChannel:
    """One place to buy customers. ``levels_cents`` is the ladder of weekly
    spends the owner is willing to choose from (for example $0 to $1,000 in $50
    steps). ``min_cents`` and ``max_cents`` bound the weekly spend (a contract
    minimum, a cap), and ``batch_cents`` says spend comes in whole batches (a
    flyer print run). :attr:`allowed` is the ladder after those rules."""

    ref: str
    levels_cents: tuple[int, ...]
    min_cents: int = 0
    max_cents: int | None = None
    batch_cents: int | None = None

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("channel ref required")
        levels = tuple(sorted(set(self.levels_cents)))
        if not levels or len(levels) > MAX_LEVELS:
            raise ValueError(f"{self.ref}: give between 1 and {MAX_LEVELS} spend levels")
        for v in levels:
            _whole(v, f"{self.ref} level")
        object.__setattr__(self, "levels_cents", levels)
        _whole(self.min_cents, "min_cents")
        if self.max_cents is not None:
            _whole(self.max_cents, "max_cents", minimum=self.min_cents)
        if self.batch_cents is not None:
            _whole(self.batch_cents, "batch_cents", minimum=1)
        if not self.allowed:
            raise ValueError(f"{self.ref}: no spend level satisfies min, max and batch")

    @property
    def allowed(self) -> tuple[int, ...]:
        hi = self.max_cents if self.max_cents is not None else math.inf
        return tuple(v for v in self.levels_cents
                     if self.min_cents <= v <= hi and (not self.batch_cents or v % self.batch_cents == 0))


def _check_channels(channels):
    if not channels or len(channels) > MAX_CHANNELS:
        raise ValueError(f"provide between 1 and {MAX_CHANNELS} channels")
    if any(not isinstance(c, AdChannel) for c in channels):
        raise ValueError("channels must be AdChannel objects")
    if len({c.ref for c in channels}) != len(channels):
        raise ValueError("duplicate channel ref")


def _check_table(table, channels, weeks, name="response"):
    """{channel: {level: [customers per week]}} covering every allowed level of every channel."""
    if set(table) != {c.ref for c in channels}:
        raise ValueError(f"{name} must give every channel, and only the channels")
    out = {}
    for c in channels:
        rows = table[c.ref]
        out[c.ref] = {}
        for lv in c.allowed:
            if lv not in rows:
                raise ValueError(f"{name}[{c.ref}] has no row for spend level {lv}")
            row = list(rows[lv])
            if len(row) != weeks:
                raise ValueError(f"{name}[{c.ref}][{lv}] needs one value per week")
            out[c.ref][lv] = [_finite(v, f"{name}[{c.ref}][{lv}]", minimum=0) for v in row]
    return out


def spend_response_scenarios(
    curves: Mapping[str, Sequence[Callable[[float, int], float]]],
    errors: Sequence[Mapping[str, float]],
    *,
    levels: Mapping[str, Sequence[int]],
    weeks: int,
    scenarios: int = 100,
    seed: int = 0,
) -> list[dict[str, dict[int, list[float]]]]:
    """Equally likely response tables: new customers per channel, spend level and week.

    ``curves[channel]`` is a sequence of curve draws (the learned curve, or a
    band of refits); each is called as ``curve(spend_cents, week)`` and returns
    the expected new customers that week at that weekly spend (the week lets a
    holiday or a season differ). ``errors`` holds held-out weeks, each a mapping
    channel -> actual / predicted on a week the model never trained on.
    Scenario k picks one curve draw (the same draw index for every channel,
    modulo each channel's number of draws) and, for every planned week, one past
    week of errors shared by every channel, so a quiet week is quiet everywhere.
    Within a scenario a bigger spend never brings fewer customers (a running
    maximum over the ladder). Deterministic for a given seed.
    """
    import numpy as np

    _whole(weeks, "weeks", minimum=1)
    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS or weeks > MAX_WEEKS:
        raise ValueError("scenario or week budget exceeded")
    if not curves or set(curves) != set(levels):
        raise ValueError("curves and levels must name the same channels")
    for ref, draws in curves.items():
        if not draws or any(not callable(f) for f in draws):
            raise ValueError(f"curves[{ref}] needs at least one callable curve")
    errs = []
    for wk in errors:
        if set(wk) != set(curves):
            raise ValueError("each error week must cover exactly the channels")
        errs.append({r: _finite(v, f"error[{r}]", minimum=0) for r, v in wk.items()})
    if not errs:
        raise ValueError("provide at least one week of held-out errors")
    lv = {r: sorted({_whole(v, f"levels[{r}]") for v in levels[r]}) for r in curves}
    base = {r: [[[_finite(float(f(s, w)), f"curve {r}", minimum=0) for w in range(weeks)] for s in lv[r]] for f in draws]
            for r, draws in curves.items()}
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        b = int(rng.integers(max(len(d) for d in curves.values())))
        picks = [errs[int(rng.integers(len(errs)))] for _ in range(weeks)]
        sc = {}
        for r in curves:
            table = base[r][b % len(base[r])]
            rows, best = {}, [0.0] * weeks
            for i, s in enumerate(lv[r]):
                best = [max(best[w], table[i][w] * picks[w][r]) for w in range(weeks)]
                rows[s] = list(best)
            sc[r] = rows
        out.append(sc)
    return out


def last_month_split(
    channels: Sequence[AdChannel],
    *,
    last_month_cents: Mapping[str, int],
    budget_cents: int,
    weeks: int,
) -> dict[str, list[int]]:
    """The incumbent rule: the same split as last month, scaled to this budget,
    spread evenly over the weeks, each week on the nearest level of the
    channel's ladder; if that overshoots the budget, the channel furthest over
    its share steps down one level until the plan fits."""
    _check_channels(channels)
    _whole(budget_cents, "budget_cents")
    _whole(weeks, "weeks", minimum=1)
    total = sum(_whole(int(last_month_cents.get(c.ref, 0)), f"last_month_cents[{c.ref}]") for c in channels)
    target = {c.ref: budget_cents * (last_month_cents.get(c.ref, 0) / total if total else 1 / len(channels)) / weeks for c in channels}
    pick = {c.ref: min(c.allowed, key=lambda v: (abs(v - target[c.ref]), v)) for c in channels}
    by = {c.ref: c for c in channels}
    while sum(pick.values()) * weeks > budget_cents:
        lower = [r for r in pick if by[r].allowed.index(pick[r]) > 0]
        if not lower:
            break
        r = max(lower, key=lambda r: (pick[r] - target[r], r))
        pick[r] = by[r].allowed[by[r].allowed.index(pick[r]) - 1]
    return {c.ref: [pick[c.ref]] * weeks for c in channels}

def simulate_ad_spend(
    channels: Sequence[AdChannel],
    spend: Mapping[str, Sequence[int]],
    response: Mapping[str, Mapping[int, Sequence[float]]],
    *,
    intake_per_week: float | Sequence[float] | None = None,
    customer_value_cents: float = 0.0,
    turned_away_cents: float = 0.0,
    max_cost_per_customer_cents: float | None = None,
) -> dict:
    """Score one spend plan against one response table (a scenario, or what actually came).

    ``spend[channel][w]`` must be one of the channel's allowed levels. Sign-ups
    in week w are the sum over channels of ``response[channel][spend][w]``; the
    front desk takes at most ``intake_per_week`` of them and the rest are turned
    away. ``value_cents`` is the quantity :func:`plan_ad_spend` maximises in
    expectation:

        customer value x customers taken - turned-away cost x turned away - spend

    ``cost_per_customer_cents`` is spend / customers taken over the plan, and
    ``within_cost_target`` says whether every week's spend / customers taken is
    under ``max_cost_per_customer_cents``.
    """
    _check_channels(channels)
    weeks = len(next(iter(spend.values()))) if spend else 0
    _whole(weeks, "weeks", minimum=1)
    if set(spend) != {c.ref for c in channels}:
        raise ValueError("spend must give every channel, and only the channels")
    table = _check_table(response, channels, weeks)
    intake = _intake(intake_per_week, weeks)
    value = _finite(customer_value_cents, "customer_value_cents", minimum=0)
    pen = _finite(turned_away_cents, "turned_away_cents", minimum=0)
    signups, by_channel, spent, week_spend = [0.0] * weeks, {}, 0, [0] * weeks
    for c in channels:
        row = list(spend[c.ref])
        if len(row) != weeks:
            raise ValueError(f"spend[{c.ref}] needs one value per week")
        by_channel[c.ref] = 0.0
        for w, s in enumerate(row):
            if s not in c.allowed:
                raise ValueError(f"spend[{c.ref}][{w}] = {s} is not on the channel's allowed ladder")
            spent += s
            week_spend[w] += s
            signups[w] += table[c.ref][s][w]
            by_channel[c.ref] += table[c.ref][s][w]
    taken = [min(s, intake[w]) if intake else s for w, s in enumerate(signups)]
    away = [s - t for s, t in zip(signups, taken)]
    customers = sum(taken)
    cpc = spent / customers if customers else (0.0 if not spent else math.inf)
    out = {"weeks": weeks, "spend_cents": spent, "spend_by_week_cents": week_spend, "signups": signups, "customers": taken, "turned_away": away,
           "signups_by_channel": by_channel, "total_customers": customers, "total_turned_away": sum(away),
           "cost_per_customer_cents": cpc,
           "value_cents": value * customers - pen * sum(away) - spent}
    if max_cost_per_customer_cents is not None:
        t = _finite(max_cost_per_customer_cents, "max_cost_per_customer_cents", minimum=0)
        out["within_cost_target"] = all(sp <= t * a + 1e-6 for sp, a in zip(week_spend, taken))
    return out


def _intake(intake_per_week, weeks):
    if intake_per_week is None:
        return None
    if isinstance(intake_per_week, (int, float)) and not isinstance(intake_per_week, bool):
        return [_finite(intake_per_week, "intake_per_week", minimum=0)] * weeks
    row = [_finite(v, "intake_per_week", minimum=0) for v in intake_per_week]
    if len(row) != weeks:
        raise ValueError("intake_per_week needs one value per week")
    return row


@dataclass(frozen=True)
class AdSpendPlan:
    status: str
    spend: dict[str, list[int]] | None
    expected_new_customers: float | None
    cost_per_customer_probability: float | None
    expected_value_cents: float | None
    spend_this_week: dict[str, int] | None = None
    total_spend_cents: int | None = None
    expected_turned_away: float | None = None
    scenarios: int = 0
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_ad_spend(
    channels: Sequence[AdChannel],
    response: Sequence[Mapping[str, Mapping[int, Sequence[float]]]],
    *,
    weeks: int,
    budget_cents: int,
    customer_value_cents: float,
    intake_per_week: float | Sequence[float] | None = None,
    max_cost_per_customer_cents: float | None = None,
    target_probability: float = 0.8,
    turned_away_cents: float = 0.0,
    time_limit_seconds: float = 60.0,
) -> AdSpendPlan:
    """Choose one spend level per channel per week, maximising expected value over scenarios.

    Decision: x_cwl = 1 when channel c spends ladder level l (cents) in week w,
    exactly one level per channel and week. In scenario k with response R_kcwl
    (customers that week at that spend), sign-ups S_kw = sum_cl R_kcwl x_cwl;
    the front desk takes a_kw <= S_kw, a_kw <= intake_w. Objective (cents), with
    customer value V and turned-away cost P:

        max (1/K) sum_kw [V a_kw - P (S_kw - a_kw)] - sum_cwl l x_cwl

    Constraints: sum_cwl l x_cwl <= budget_cents (ONE budget over the plan for
    every channel: what the cash plan leaves for marketing); with
    ``max_cost_per_customer_cents`` T, binaries u_k and, for every week w,
    sum_cl l x_cwl - T a_kw <= budget_cents u_k, with sum_k u_k <= floor((1 - p) K):
    in at least p = ``target_probability`` of scenarios the cost per customer
    taken stays under T in every week of the plan (a joint promise, so a plan
    cannot meet it by spending little in later weeks it will re-plan anyway). Taking a customer is always worth more than turning
    one away, so at the optimum a_kw = min(S_kw, intake_w), exactly as
    :func:`simulate_ad_spend` scores it. A two-stage stochastic MILP solved
    exactly (to HiGHS's default MIP gap); ``INFEASIBLE`` when minimum spends
    exceed the budget or the cost target cannot be met. The plan is a proposal
    for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    _check_channels(channels)
    _whole(weeks, "weeks", minimum=1)
    if weeks > MAX_WEEKS:
        raise ValueError(f"weeks is limited to {MAX_WEEKS}")
    _whole(budget_cents, "budget_cents")
    V = _finite(customer_value_cents, "customer_value_cents", minimum=0)
    P = _finite(turned_away_cents, "turned_away_cents", minimum=0)
    intake = _intake(intake_per_week, weeks)
    T = None if max_cost_per_customer_cents is None else _finite(max_cost_per_customer_cents, "max_cost_per_customer_cents", minimum=0)
    p = _finite(target_probability, "target_probability", minimum=0, maximum=1)
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)
    if not response or len(response) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} response scenarios")
    tables = [_check_table(sc, channels, weeks, "response scenario") for sc in response]
    K = len(tables)

    xs = [(c.ref, w, lv) for c in channels for w in range(weeks) for lv in c.allowed]
    a0 = len(xs)
    s0 = a0 + K * weeks
    u0 = s0 + K * weeks
    nv = u0 + (K if T is not None else 0)
    if nv > MAX_VARIABLES:
        raise ValueError("plan too large; use fewer weeks, levels or scenarios")
    A = lambda k, w: a0 + k * weeks + w  # noqa: E731
    S = lambda k, w: s0 + k * weeks + w  # noqa: E731

    obj = np.zeros(nv)
    lower, upper = np.zeros(nv), np.full(nv, np.inf)
    integrality = np.zeros(nv, dtype=int)
    for j, (_, _, lv) in enumerate(xs):  # minimise: spend - value
        obj[j] = lv
        upper[j] = 1
        integrality[j] = 1
    for k in range(K):
        for w in range(weeks):
            obj[A(k, w)] = -(V + P) / K
            obj[S(k, w)] = P / K
            if intake is not None:
                upper[A(k, w)] = intake[w]
    if T is not None:
        upper[u0:] = 1
        integrality[u0:] = 1

    rows, cols, vals, lb, ub = [], [], [], [], []

    def row(entries, low, high):
        r = len(lb)
        for col, val in entries:
            rows.append(r)
            cols.append(col)
            vals.append(val)
        lb.append(low)
        ub.append(high)

    for c in channels:  # one level per channel and week
        for w in range(weeks):
            row([(j, 1.0) for j, (r, ww, _) in enumerate(xs) if r == c.ref and ww == w], 1.0, 1.0)
    row([(j, float(lv)) for j, (_, _, lv) in enumerate(xs)], -np.inf, float(budget_cents))  # one shared budget
    for k, tb in enumerate(tables):
        for w in range(weeks):
            # S_kw = sum R x ; a_kw <= S_kw
            row([(S(k, w), 1.0)] + [(j, -tb[r][lv][ww]) for j, (r, ww, lv) in enumerate(xs) if ww == w], 0.0, 0.0)
            row([(A(k, w), 1.0), (S(k, w), -1.0)], -np.inf, 0.0)
        if T is not None:  # every week: spend_w - T * customers_kw <= M u_k (one u_k for all weeks: a joint promise)
            M = float(max(budget_cents, 1))
            for w in range(weeks):
                row([(j, float(lv)) for j, (_, ww, lv) in enumerate(xs) if ww == w] + [(A(k, w), -T), (u0 + k, -M)], -np.inf, 0.0)
    if T is not None:
        row([(u0 + k, 1.0) for k in range(K)], -np.inf, float(math.floor((1 - p) * K + 1e-9)))

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), nv)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return AdSpendPlan(status, None, None, None, None, scenarios=K)
    x = result.x
    spend = {c.ref: [0] * weeks for c in channels}
    for j, (r, w, lv) in enumerate(xs):
        if x[j] > 0.5:
            spend[r][w] = lv
    outs = [simulate_ad_spend(channels, spend, tb, intake_per_week=intake, customer_value_cents=V,
                              turned_away_cents=P, max_cost_per_customer_cents=T) for tb in tables]
    return AdSpendPlan(
        status, spend,
        expected_new_customers=float(np.mean([o["total_customers"] for o in outs])),
        cost_per_customer_probability=(float(np.mean([o["within_cost_target"] for o in outs])) if T is not None else None),
        expected_value_cents=float(np.mean([o["value_cents"] for o in outs])),
        spend_this_week={r: v[0] for r, v in spend.items()},
        total_spend_cents=int(sum(sum(v) for v in spend.values())),
        expected_turned_away=float(np.mean([o["total_turned_away"] for o in outs])),
        scenarios=K, mip_gap=float(getattr(result, "mip_gap", 0.0) or 0.0),
    )


def _status(result):
    """Map a SciPy/HiGHS result onto stable names and say whether x is usable."""
    if result.status == 0:
        return "OPTIMAL", True
    if result.status == 1:
        return ("TIME_LIMIT_FEASIBLE", True) if result.x is not None else ("TIME_LIMIT_NO_SOLUTION", False)
    if result.status == 2:
        return "INFEASIBLE", False
    if result.status == 3:
        return "UNBOUNDED", False
    return "SOLVER_ERROR", False
