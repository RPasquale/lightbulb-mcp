"""Markdown Golden Loop: a learned price response feeding an exact markdown plan.

The loop for a shop with stock that loses its value at a known time (a bakery
at closing, a grocer's short-dated stock, a florist, seasonal clothing):

1. learn how many units sell in a selling period at each price with a count
   :mod:`lightbulb.learning` task (or any forecaster) whose features include
   the discount, from history in which prices were varied on purpose; keep the
   held-out days it never trained on and :func:`day_ratios` turns each into one
   ratio of what sold to what was predicted (a slow day is slow at every price);
2. :func:`price_response_scenarios` turns the predicted demand for every
   remaining period at every price level into equally likely demand paths:
   each scenario scales the whole day by one past day's ratio, then draws
   Poisson demand with common random numbers, so a deeper discount never sells
   fewer units than a shallower one in the same scenario;
3. :func:`plan_markdowns` chooses one price level per period (prices only go
   down, with a limit on how many times) to maximise expected revenue plus the
   salvage value of what is left, with an optional floor on the average price
   per unit sold and an optional hard limit on the share of scenarios that end
   with more than a set amount of waste;
4. a person approves the price plan; nothing here changes a price tag.
   :func:`simulate_markdowns` scores any price plan against the demand that
   actually came, so the loop can be compared with the incumbent rule
   (:func:`fixed_markdown_rule`: one fixed discount from a fixed hour) on
   held-out days.

Money is in integer cents, stock in whole units and time in selling periods
(period 0 is the next one). The solver is SciPy's ``milp`` (HiGHS), installed by
``lightbulb-sdk[workflow-learning]``. Every plan carries the solver status and
``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

__all__ = [
    "MarkdownPlan",
    "PriceLevel",
    "day_ratios",
    "fixed_markdown_rule",
    "plan_markdowns",
    "price_response_scenarios",
    "simulate_markdowns",
]

MAX_LEVELS = 20
MAX_PERIODS = 96
MAX_SCENARIOS = 1000
MAX_VARIABLES = 400_000
MAX_RATIO = 20.0
APPROVAL_NOTE = "Proposal for human approval; it does not change any price."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
        from scipy.stats import poisson
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use markdown planning.") from exc
    return np, Bounds, LinearConstraint, milp, coo_matrix, poisson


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
class PriceLevel:
    """One price on the markdown ladder. Levels are given from the full price
    down; a plan may only move down the ladder."""

    ref: str
    price_cents: int

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("price level ref required")
        _whole(self.price_cents, "price_cents")


def _check_levels(levels):
    if not levels or len(levels) > MAX_LEVELS:
        raise ValueError(f"provide between 1 and {MAX_LEVELS} price levels")
    if any(not isinstance(l, PriceLevel) for l in levels):
        raise ValueError("levels must be PriceLevel objects")
    if len({l.ref for l in levels}) != len(levels):
        raise ValueError("duplicate price level ref")
    if any(a.price_cents <= b.price_cents for a, b in zip(levels, levels[1:])):
        raise ValueError("levels must go strictly down in price, full price first")
    return list(levels)


def _check_demand(demand, periods, n_levels, name="demand"):
    if len(demand) != periods:
        raise ValueError(f"{name} needs one row per period")
    out = []
    for t, row in enumerate(demand):
        if len(row) != n_levels:
            raise ValueError(f"{name}[{t}] needs one value per price level")
        out.append([_whole(v, f"{name}[{t}]") for v in row])
    return out


def fixed_markdown_rule(levels: Sequence[PriceLevel], periods: int, *, discount_from: int, level_ref: str) -> list[str]:
    """The incumbent rule: full price until period ``discount_from``, then one
    fixed discount (``level_ref``) until the end."""
    levels = _check_levels(levels)
    _whole(periods, "periods", minimum=1)
    _whole(discount_from, "discount_from")
    if level_ref not in {l.ref for l in levels}:
        raise ValueError(f"unknown price level {level_ref}")
    return [levels[0].ref if t < discount_from else level_ref for t in range(periods)]


def day_ratios(days: Sequence[Sequence[tuple[float, float]]]) -> list[float]:
    """One demand ratio per held-out day: sum(actual) / sum(predicted) over the
    day's (predicted, actual) pairs, bounded to [1/20, 20]. A day with nothing
    predicted is skipped. The list is the day-to-day risk the plan must carry."""
    out = []
    for day in days:
        pred = sum(_finite(p, "predicted", minimum=0) for p, _ in day)
        act = sum(_finite(a, "actual", minimum=0) for _, a in day)
        if pred > 0:
            out.append(round(min(MAX_RATIO, max(1 / MAX_RATIO, act / pred)), 6))
    if not out:
        raise ValueError("no held-out day had any predicted demand")
    return out


def price_response_scenarios(
    expected: Sequence[Sequence[float]],
    ratios: Sequence[float] = (1.0,),
    *,
    scenarios: int = 100,
    seed: int = 0,
) -> list[list[list[int]]]:
    """Equally likely demand paths, ``out[k][t][l]`` units wanted in period t
    of scenario k if the price is level l.

    ``expected[t][l]`` is the predicted mean demand in period t at level l
    (from the learned price-response model). Scenario k scales the whole day by
    one past day's ratio (from :func:`day_ratios`), then draws Poisson demand
    using one uniform number per period for every level (common random
    numbers): when the means go up as the price goes down, so does the demand
    in every scenario. Deterministic for a given seed.
    """
    np, *_, poisson = _require_scipy()
    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS:
        raise ValueError("scenario budget exceeded")
    if not expected or len(expected) > MAX_PERIODS:
        raise ValueError(f"provide between 1 and {MAX_PERIODS} periods")
    n_levels = len(expected[0])
    if not 1 <= n_levels <= MAX_LEVELS or any(len(row) != n_levels for row in expected):
        raise ValueError("every period needs the same number of price levels")
    mean = np.array([[_finite(v, "expected", minimum=0) for v in row] for row in expected])
    rs = [_finite(r, "ratio", minimum=0, maximum=MAX_RATIO) for r in ratios]
    if not rs:
        raise ValueError("provide at least one day ratio (1.0 for no day effect)")
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        r = rs[int(rng.integers(len(rs)))]
        u = rng.random(len(mean))
        out.append([[int(poisson.ppf(u[t], r * m)) if r * m > 0 else 0 for m in mean[t]] for t in range(len(mean))])
    return out


def simulate_markdowns(
    levels: Sequence[PriceLevel],
    price_by_period: Sequence[str],
    demand: Sequence[Sequence[int]],
    *,
    stock: int,
    salvage_cents: int = 0,
) -> dict:
    """Score a price plan against one demand path, period by period.

    ``demand[t][l]`` is what customers would buy in period t at level l. In
    period t at the chosen level, sales = min(demand, stock left); what is left
    at the end is waste, worth ``salvage_cents`` a unit (negative for a
    disposal cost). ``value_cents`` = revenue + salvage is the quantity
    :func:`plan_markdowns` maximises in expectation.
    """
    levels = _check_levels(levels)
    _whole(stock, "stock")
    if isinstance(salvage_cents, bool) or not isinstance(salvage_cents, int):
        raise ValueError("salvage_cents must be an integer")
    index = {l.ref: i for i, l in enumerate(levels)}
    if any(p not in index for p in price_by_period):
        raise ValueError("price_by_period names an unknown level")
    demand = _check_demand(demand, len(price_by_period), len(levels))
    left, revenue, sold = stock, 0, []
    for t, ref in enumerate(price_by_period):
        s = min(left, demand[t][index[ref]])
        left -= s
        revenue += s * levels[index[ref]].price_cents
        sold.append(s)
    units = sum(sold)
    return {"sold": sold, "units_sold": units, "revenue_cents": revenue, "waste_units": left,
            "salvage_cents": left * salvage_cents, "value_cents": revenue + left * salvage_cents,
            "average_price_cents": revenue / units if units else None,
            "sell_through": units / stock if stock else 1.0}


@dataclass(frozen=True)
class MarkdownPlan:
    status: str
    price_by_period: list[str] | None
    changes: int | None
    expected_value_cents: float | None
    expected_revenue_cents: float | None
    expected_units_sold: float | None
    expected_waste_units: float | None
    waste_breach_share: float | None
    average_price_cents: float | None
    scenarios: int
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_markdowns(
    levels: Sequence[PriceLevel],
    demand: Sequence[Sequence[Sequence[int]]],
    *,
    stock: int,
    salvage_cents: int = 0,
    start_level: str | None = None,
    max_changes: int | None = None,
    min_average_price_cents: float | None = None,
    max_waste_units: int | None = None,
    max_waste_share: float | None = None,
    time_limit_seconds: float = 60.0,
) -> MarkdownPlan:
    """Choose one price level per period, maximising expected revenue plus salvage.

    Decision: y_tl = 1 if period t is priced at level l, sum_l y_tl = 1. Prices
    only go down: sum_l l y_tl >= sum_l l y_(t-1)l (levels numbered from full
    price), starting no higher than ``start_level``; a binary c_t marks a change
    (c_t >= y_(t-1)l - y_tl for every l) and sum_t c_t <= ``max_changes``. In
    scenario k with D_ktl units wanted, sales s_ktl <= D_ktl y_tl and stock
    I_kt = I_k(t-1) - sum_l s_ktl >= 0 (I_k(-1) = stock). Objective (cents):

        max (1/K) sum_k [ sum_tl p_l s_ktl + salvage * I_k(T-1) ]

    With ``min_average_price_cents`` = f, sum_ktl (p_l - f) s_ktl >= 0 keeps the
    average price per unit sold at or above f (a margin floor). With
    ``max_waste_units`` W and ``max_waste_share`` alpha, a binary w_k marks
    scenarios allowed to end with more than W units, I_k(T-1) <= W + stock w_k
    and sum_k w_k <= floor(alpha K): a hard chance constraint on waste. A
    two-stage stochastic MILP solved exactly (to HiGHS's default MIP gap). The
    plan is a proposal for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix, _ = _require_scipy()
    levels = _check_levels(levels)
    _whole(stock, "stock", minimum=1)
    if isinstance(salvage_cents, bool) or not isinstance(salvage_cents, int):
        raise ValueError("salvage_cents must be an integer")
    if salvage_cents > levels[-1].price_cents:
        raise ValueError("salvage_cents cannot exceed the lowest price (selling must never pay less than keeping)")
    if not demand or len(demand) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} demand scenarios")
    T = len(demand[0])
    if not 1 <= T <= MAX_PERIODS:
        raise ValueError(f"scenarios need between 1 and {MAX_PERIODS} periods")
    D = np.array([_check_demand(sc, T, len(levels), "demand scenario") for sc in demand], float)
    K, L = D.shape[0], len(levels)
    first = 0
    if start_level is not None:
        refs = [l.ref for l in levels]
        if start_level not in refs:
            raise ValueError(f"unknown start level {start_level}")
        first = refs.index(start_level)
    if max_changes is not None:
        _whole(max_changes, "max_changes")
    if min_average_price_cents is not None:
        _finite(min_average_price_cents, "min_average_price_cents", minimum=0)
    if (max_waste_units is None) != (max_waste_share is None):
        raise ValueError("give max_waste_units and max_waste_share together")
    if max_waste_units is not None:
        _whole(max_waste_units, "max_waste_units")
        if not 0 <= _finite(max_waste_share, "max_waste_share") < 1:
            raise ValueError("max_waste_share must be in [0, 1)")
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)
    price = np.array([l.price_cents for l in levels], float)

    # layout: [y_tl] [c_t] [s_ktl] [I_kt] [w_k]
    y0, c0 = 0, T * L
    s0 = c0 + T
    i0 = s0 + K * T * L
    w0 = i0 + K * T
    nw = K if max_waste_units is not None else 0
    n = w0 + nw
    if n > MAX_VARIABLES:
        raise ValueError("plan too large; use fewer scenarios, periods or levels")
    yv = lambda t, l: y0 + t * L + l  # noqa: E731
    sv = lambda k, t, l: s0 + (k * T + t) * L + l  # noqa: E731
    iv = lambda k, t: i0 + k * T + t  # noqa: E731

    obj = np.zeros(n)
    for k in range(K):
        for t in range(T):
            for l in range(L):
                obj[sv(k, t, l)] = -price[l] / K
        obj[iv(k, T - 1)] = -salvage_cents / K
    lower, upper = np.zeros(n), np.full(n, np.inf)
    upper[y0:s0] = 1
    upper[w0:] = 1
    for l in range(first):  # nothing above the starting level
        for t in range(T):
            upper[yv(t, l)] = 0
    integrality = np.zeros(n, dtype=int)
    integrality[y0:s0] = 1
    integrality[w0:] = 1

    rows, cols, vals, lb, ub = [], [], [], [], []

    def row(entries, low, high):
        r = len(lb)
        for col, val in entries:
            rows.append(r)
            cols.append(col)
            vals.append(val)
        lb.append(low)
        ub.append(high)

    for t in range(T):
        row([(yv(t, l), 1.0) for l in range(L)], 1.0, 1.0)  # one price per period
        if t:
            row([(yv(t, l), float(l)) for l in range(L)] + [(yv(t - 1, l), -float(l)) for l in range(L)], 0.0, np.inf)  # only down
            for l in range(L):  # c_t >= y_(t-1)l - y_tl
                row([(c0 + t, 1.0), (yv(t - 1, l), -1.0), (yv(t, l), 1.0)], 0.0, np.inf)
    if max_changes is not None:
        row([(c0 + t, 1.0) for t in range(1, T)], 0.0, float(max_changes))
    for k in range(K):
        for t in range(T):
            for l in range(L):  # s <= D y
                row([(sv(k, t, l), 1.0), (yv(t, l), -D[k, t, l])], -np.inf, 0.0)
            # I_kt - I_k(t-1) + sum_l s_ktl = 0  (I_k(-1) = stock)
            entries = [(iv(k, t), 1.0)] + [(sv(k, t, l), 1.0) for l in range(L)]
            if t:
                entries.append((iv(k, t - 1), -1.0))
            row(entries, float(0 if t else stock), float(0 if t else stock))
    if min_average_price_cents is not None:
        f = float(min_average_price_cents)
        row([(sv(k, t, l), price[l] - f) for k in range(K) for t in range(T) for l in range(L) if price[l] != f], 0.0, np.inf)
    if nw:
        for k in range(K):
            row([(iv(k, T - 1), 1.0), (w0 + k, -float(stock))], -np.inf, float(max_waste_units))
        row([(w0 + k, 1.0) for k in range(K)], 0.0, float(math.floor(max_waste_share * K + 1e-9)))

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), n)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return MarkdownPlan(status, None, None, None, None, None, None, None, None, K)
    x = result.x
    plan = [levels[max(range(L), key=lambda l: x[yv(t, l)])].ref for t in range(T)]
    outs = [simulate_markdowns(levels, plan, sc.astype(int).tolist(), stock=stock, salvage_cents=salvage_cents) for sc in D]
    units = sum(o["units_sold"] for o in outs)
    revenue = sum(o["revenue_cents"] for o in outs)
    return MarkdownPlan(
        status, plan, sum(a != b for a, b in zip(plan, plan[1:])),
        expected_value_cents=float(np.mean([o["value_cents"] for o in outs])),
        expected_revenue_cents=revenue / K, expected_units_sold=units / K,
        expected_waste_units=float(np.mean([o["waste_units"] for o in outs])),
        waste_breach_share=float(np.mean([o["waste_units"] > max_waste_units for o in outs])) if nw else None,
        average_price_cents=revenue / units if units else None,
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
