"""Quote Golden Loop: learned win probabilities feeding one exact markup plan for every open quote.

The loop for a business that prices one-off jobs and has a fixed crew to do
them (a kitchen fitter, an electrician, a cleaning firm, a print shop):

1. learn how likely a customer is to accept a quote with a binary
   :mod:`lightbulb.learning` task whose features include the markup over the
   job's loaded cost (or any calibrated classifier), and predict each open
   request's acceptance probability at every markup on a short ladder; keep the
   held-out weeks' logit shifts (``booking_planning.day_shifts`` on quotes
   grouped by week) as the risk that a whole week accepts more or less than
   predicted;
2. :func:`win_scenarios` turns those probabilities into equally likely
   accept/decline scenarios with one random number per request (common random
   numbers across markups, so a lower price never wins less) and one shared
   week shift per scenario;
3. :func:`plan_quotes` chooses one markup per request, or declines it, to
   maximise expected margin minus the cost of overtime, so that in at least
   1 - ``overbook_probability`` of the scenarios no start week takes on more
   crew-days than the crew has plus the allowed overtime, with an optional floor
   on the average markup of quoted work;
4. a person approves the quotes; nothing here sends one. :func:`simulate_quotes`
   scores any set of quotes against what customers actually did and the crew's
   calendar, and :func:`cost_plus_quotes` is the incumbent rule (the same markup
   on every job, first come first served).

How it differs from what is already in the SDK: ``job_quote`` prices one job
from its loaded cost and says whether the price clears a floor (it estimates no
win probability); ``markdown_planning`` (0.31.0) learns how price moves units of
perishable stock sold per hour; ``booking_planning`` (0.30.0) learns attendance
of booked clients. This module learns acceptance of one-off bids as a function
of price and prices every open bid together against a shared crew calendar.

Money is in integer cents, work in crew-days and time in whole weeks. The
solver is SciPy's ``milp`` (HiGHS), installed by
``lightbulb-sdk[workflow-learning]``. Every plan carries the solver status and
``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

__all__ = [
    "QuotePlan",
    "QuoteRequest",
    "cost_plus_quotes",
    "plan_quotes",
    "simulate_quotes",
    "win_scenarios",
]

MAX_REQUESTS = 200
MAX_LEVELS = 12
MAX_SCENARIOS = 1000
MAX_VARIABLES = 400_000
APPROVAL_NOTE = "Proposal for human approval; it does not send any quote."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use quote planning.") from exc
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
class QuoteRequest:
    """One open request for a quote. ``cost_cents`` is the job's loaded cost
    (labour at normal rates, materials, overheads); quoting markup m asks
    ``cost_cents * (1 + m)`` and earns ``cost_cents * m`` if accepted.
    ``crew_days`` is the work it needs in ``start_week`` (weeks from now).
    ``must_quote`` requests (a repeat customer) cannot be declined."""

    ref: str
    cost_cents: int
    crew_days: float
    start_week: int
    job_type: str = ""
    must_quote: bool = False

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("request ref required")
        _whole(self.cost_cents, "cost_cents", minimum=1)
        _finite(self.crew_days, "crew_days", minimum=0)
        _whole(self.start_week, "start_week")
        if not isinstance(self.must_quote, bool):
            raise ValueError("must_quote must be True or False")


def _check_requests(requests):
    if not requests or len(requests) > MAX_REQUESTS:
        raise ValueError(f"provide between 1 and {MAX_REQUESTS} requests")
    if any(not isinstance(r, QuoteRequest) for r in requests):
        raise ValueError("requests must be QuoteRequest objects")
    if len({r.ref for r in requests}) != len(requests):
        raise ValueError("duplicate request ref")


def _check_markups(markups):
    ms = [_finite(m, "markup", minimum=-0.99) for m in markups]
    if not ms or len(ms) > MAX_LEVELS:
        raise ValueError(f"provide between 1 and {MAX_LEVELS} markups")
    if any(b <= a for a, b in zip(ms, ms[1:])):
        raise ValueError("markups must be strictly increasing (the ladder, cheapest first)")
    return ms


def _capacity(crew_days_per_week, weeks, name="crew_days_per_week"):
    if isinstance(crew_days_per_week, Mapping):
        missing = [w for w in weeks if w not in crew_days_per_week]
        if missing:
            raise ValueError(f"{name} has no entry for start week(s) {missing}")
        return {w: _finite(crew_days_per_week[w], f"{name}[{w}]", minimum=0) for w in weeks}
    c = _finite(crew_days_per_week, name, minimum=0)
    return {w: c for w in weeks}


def _logit(p):
    p = min(max(p, 1e-9), 1 - 1e-9)
    return math.log(p / (1 - p))


def win_scenarios(
    win_probability: Mapping[str, Sequence[float]],
    *,
    week_shocks: Sequence[float] = (),
    scenarios: int = 100,
    seed: int = 0,
) -> list[dict[str, list[bool]]]:
    """Equally likely accept/decline scenarios for every request at every markup.

    ``win_probability[ref][l]`` is the probability the customer accepts at the
    l-th markup of the ladder (cheapest first). Probabilities are made
    non-increasing along the ladder (a running minimum: a dearer quote is never
    likelier to win). Scenario k draws one uniform number u per request and,
    when ``week_shocks`` is given, one logit shift s from it (a week when every
    customer was keener or warier than predicted); request j is won at level l
    when u < sigmoid(logit(p_jl) + s). The same u is used at every level, so a
    scenario that wins at a price also wins at every cheaper price.
    Deterministic for a given seed.
    """
    import numpy as np

    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS:
        raise ValueError(f"scenarios are limited to {MAX_SCENARIOS}")
    if not win_probability:
        raise ValueError("provide win probabilities")
    refs = list(win_probability)
    probs = {}
    width = None
    for r in refs:
        row = [_finite(p, f"win_probability[{r}]", minimum=0, maximum=1) for p in win_probability[r]]
        if not row or (width is not None and len(row) != width):
            raise ValueError("every request needs one probability per markup")
        width = len(row)
        for i in range(1, len(row)):
            row[i] = min(row[i], row[i - 1])
        probs[r] = row
    shocks = [_finite(s, "week shock", minimum=-20, maximum=20) for s in week_shocks]
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        s = shocks[int(rng.integers(len(shocks)))] if shocks else 0.0
        u = rng.random(len(refs))
        sc = {}
        for j, r in enumerate(refs):
            sc[r] = [bool(u[j] < 1 / (1 + math.exp(-(_logit(p) + s)))) if 0 < p < 1 else bool(p >= 1) for p in probs[r]]
        out.append(sc)
    return out


def cost_plus_quotes(requests: Sequence[QuoteRequest], *, markup: float = 0.25) -> dict[str, float]:
    """The incumbent rule: the same markup on every request, nothing declined."""
    _check_requests(requests)
    m = _finite(markup, "markup", minimum=-0.99)
    return {r.ref: m for r in requests}


def simulate_quotes(
    requests: Sequence[QuoteRequest],
    markups_chosen: Mapping[str, float | None],
    accepted: Mapping[str, bool],
    *,
    crew_days_per_week: float | Mapping[int, float],
    overtime_days: float | Mapping[int, float] = 0.0,
    overtime_cents_per_day: float = 0.0,
) -> dict:
    """Score a set of quotes against what customers did.

    ``markups_chosen[ref]`` is the markup quoted (absent or None: declined) and
    ``accepted[ref]`` whether the customer accepted the price they were quoted
    (only quoted requests are read). Won work lands in its start week; crew-days
    over the week's capacity are overtime, each costing
    ``overtime_cents_per_day``, and a week whose overtime exceeds the allowance
    ``overtime_days`` is overbooked (work that must be subcontracted or
    delayed). ``profit_cents`` = margin on won jobs - overtime cost: the
    quantity :func:`plan_quotes` maximises in expectation.
    """
    _check_requests(requests)
    weeks = sorted({r.start_week for r in requests})
    cap = _capacity(crew_days_per_week, weeks)
    allow = _capacity(overtime_days, weeks, "overtime_days")
    pay = _finite(overtime_cents_per_day, "overtime_cents_per_day", minimum=0)
    won, quoted, margin, revenue = [], [], 0.0, 0.0
    load = {w: 0.0 for w in weeks}
    for r in requests:
        m = markups_chosen.get(r.ref)
        if m is None:
            continue
        m = _finite(m, f"markup[{r.ref}]", minimum=-0.99)
        quoted.append(r.ref)
        if r.ref not in accepted:
            raise ValueError(f"accepted has no outcome for quoted request {r.ref}")
        if bool(accepted[r.ref]):
            won.append(r.ref)
            margin += r.cost_cents * m
            revenue += r.cost_cents * (1 + m)
            load[r.start_week] += r.crew_days
    over = {w: max(0.0, load[w] - cap[w]) for w in weeks}
    overbooked = [w for w in weeks if over[w] > allow[w] + 1e-9]
    cost = pay * sum(over.values())
    return {"quoted": quoted, "won": won, "declined": [r.ref for r in requests if markups_chosen.get(r.ref) is None],
            "revenue_cents": revenue, "margin_cents": margin, "crew_days_by_week": load, "overtime_days_by_week": over,
            "overtime_cents": cost, "overbooked_weeks": overbooked, "profit_cents": margin - cost}


@dataclass(frozen=True)
class QuotePlan:
    status: str
    markups: dict[str, float] | None
    declined: list[str] | None
    expected_margin_cents: float | None
    expected_wins: float | None
    overbook_probability: float | None
    expected_overtime_days: float | None = None
    expected_profit_cents: float | None = None
    scenarios: int = 0
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_quotes(
    requests: Sequence[QuoteRequest],
    markups: Sequence[float],
    wins: Sequence[Mapping[str, Sequence[bool]]],
    *,
    crew_days_per_week: float | Mapping[int, float],
    overtime_days: float | Mapping[int, float] = 0.0,
    overtime_cents_per_day: float = 0.0,
    overbook_probability: float = 0.1,
    margin_floor: float | None = None,
    time_limit_seconds: float = 60.0,
) -> QuotePlan:
    """Choose one markup per request (or decline it), maximising expected profit over scenarios.

    Decision: x_jl = 1 if request j is quoted at markup m_l (sum_l x_jl <= 1;
    = 1 for ``must_quote``). In scenario k, W_jlk = 1 if the customer would
    accept j at level l (from :func:`win_scenarios`). Won crew-days in start
    week w are L_wk = sum_{j in w, l} e_j W_jlk x_jl; overtime o_wk >= L_wk - C_w,
    o_wk >= 0; v_k = 1 marks a scenario allowed to overbook.

        max (1/K) sum_k [ sum_jl c_j m_l W_jlk x_jl - p_o sum_w o_wk ]

    subject to: L_wk - C_w - A_w <= M_w v_k (an overbooked week is one with more
    overtime than the allowance A_w) and sum_k v_k <= floor(overbook_probability K):
    in at least 1 - overbook_probability of the scenarios no week is overbooked
    (a chance constraint; overbook_probability=1 switches it off). With
    ``margin_floor`` f: sum_jl c_j (m_l - f) x_jl >= 0, the cost-weighted average
    markup of the quoted work stays at or above f. x and v binary. A two-stage
    stochastic MILP solved exactly (to HiGHS's default MIP gap); INFEASIBLE when
    the must-quote requests alone break the promise. The plan is a proposal for
    a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    _check_requests(requests)
    ms = _check_markups(markups)
    L, J = len(ms), len(requests)
    if not wins or len(wins) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} win scenarios")
    W = np.zeros((len(wins), J, L))
    for k, sc in enumerate(wins):
        for j, r in enumerate(requests):
            row = sc.get(r.ref)
            if row is None or len(row) != L:
                raise ValueError(f"win scenario {k} needs one outcome per markup for {r.ref}")
            W[k, j] = [bool(x) for x in row]
    K = W.shape[0]
    weeks = sorted({r.start_week for r in requests})
    cap = _capacity(crew_days_per_week, weeks)
    allow = _capacity(overtime_days, weeks, "overtime_days")
    pay = _finite(overtime_cents_per_day, "overtime_cents_per_day", minimum=0)
    alpha = _finite(overbook_probability, "overbook_probability", minimum=0, maximum=1)
    floor_m = None if margin_floor is None else _finite(margin_floor, "margin_floor", minimum=-0.99)
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)

    nw = len(weeks)
    widx = {w: i for i, w in enumerate(weeks)}
    x0, o0 = 0, J * L
    v0 = o0 + nw * K
    chance = alpha < 1
    nv = v0 + (K if chance else 0)
    if nv > MAX_VARIABLES:
        raise ValueError("plan too large; use fewer scenarios or requests")
    X = lambda j, l: x0 + j * L + l  # noqa: E731
    O = lambda w, k: o0 + widx[w] * K + k  # noqa: E731

    obj = np.zeros(nv)
    lower, upper = np.zeros(nv), np.full(nv, np.inf)
    integrality = np.zeros(nv, dtype=int)
    for j, r in enumerate(requests):
        for l, m in enumerate(ms):
            obj[X(j, l)] = -r.cost_cents * m * W[:, j, l].mean()
            upper[X(j, l)] = 1
            integrality[X(j, l)] = 1
    obj[o0:v0] = pay / K
    if chance:
        upper[v0:] = 1
        integrality[v0:] = 1

    rows, cols, vals, lb, ub = [], [], [], [], []

    def row(entries, low, high):
        rr = len(lb)
        for col, val in entries:
            rows.append(rr)
            cols.append(col)
            vals.append(val)
        lb.append(low)
        ub.append(high)

    for j, r in enumerate(requests):  # one markup or decline
        row([(X(j, l), 1.0) for l in range(L)], 1.0 if r.must_quote else 0.0, 1.0)
    for w in weeks:
        mine = [j for j, r in enumerate(requests) if r.start_week == w]
        big = sum(requests[j].crew_days for j in mine)
        for k in range(K):
            load = [(X(j, l), float(requests[j].crew_days * W[k, j, l])) for j in mine for l in range(L) if W[k, j, l]]
            # o_wk >= L_wk - C_w
            row(load + [(O(w, k), -1.0)], -np.inf, cap[w])
            # L_wk - C_w - A_w <= M_w v_k
            if chance and big > cap[w] + allow[w]:
                row(load + [(v0 + k, -float(big))], -np.inf, cap[w] + allow[w])
    if chance:
        row([(v0 + k, 1.0) for k in range(K)], 0.0, float(math.floor(alpha * K + 1e-9)))
    if floor_m is not None:
        row([(X(j, l), float(r.cost_cents * (m - floor_m))) for j, r in enumerate(requests) for l, m in enumerate(ms)], 0.0, np.inf)

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), nv)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return QuotePlan(status, None, None, None, None, None, scenarios=K)
    x = result.x
    chosen = {}
    for j, r in enumerate(requests):
        for l, m in enumerate(ms):
            if x[X(j, l)] > 0.5:
                chosen[r.ref] = m
    level = {r.ref: ms.index(chosen[r.ref]) for r in requests if r.ref in chosen}
    outs = []
    for k in range(K):
        acc = {ref: bool(W[k, j, level[ref]]) for j, r in enumerate(requests) for ref in [r.ref] if ref in level}
        outs.append(simulate_quotes(requests, chosen, acc, crew_days_per_week=cap, overtime_days=allow, overtime_cents_per_day=pay))
    return QuotePlan(
        status, chosen, [r.ref for r in requests if r.ref not in chosen],
        expected_margin_cents=float(np.mean([o["margin_cents"] for o in outs])),
        expected_wins=float(np.mean([len(o["won"]) for o in outs])),
        overbook_probability=float(np.mean([bool(o["overbooked_weeks"]) for o in outs])),
        expected_overtime_days=float(np.mean([sum(o["overtime_days_by_week"].values()) for o in outs])),
        expected_profit_cents=float(np.mean([o["profit_cents"] for o in outs])),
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
