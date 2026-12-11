"""Reorder Golden Loop: learned demand per product feeding one exact order plan for the whole stockroom.

The loop for a shop or kitchen that buys many products from a few suppliers
(a takeaway, a cafe, a corner shop, a salon's retail shelf):

1. learn each product's daily demand with a count :mod:`lightbulb.learning`
   task (or any forecaster) and keep its errors on held-out days, grouped by
   week; :func:`demand_paths` turns the forecasts for the coming days and those
   errors into equally likely demand paths for every product at once (each
   path replays one past week's errors for every product, so a busy week is
   busy for everything);
2. :func:`plan_reorders` chooses how many whole cases of each product to order
   on each of its supplier's order days, knowing each product's own lead time
   and what is already on order, to maximise expected sales revenue minus
   purchases, delivery fees and holding cost (stock left at the end is valued
   at cost), under one purchasing budget shared by every product,
   shared storage space per zone (walk-in, freezer, shelf), minimum orders, and
   an optional fill-rate target per product;
3. a person approves the order; nothing here places it. :func:`simulate_inventory`
   replays any order schedule against the demand that actually came and
   carries stock and the order pipeline forward, so the plan can be re-made on
   every order day (rolling horizon) and compared with the incumbent rule
   (:func:`min_max_orders`: when stock plus on-order falls to a minimum, order
   up to a maximum) on held-out weeks.

How it differs from ``production_planning.plan_ingredient_order`` (0.28.0):
that function orders ONE ingredient into ONE store for a short plan, with no
lead time, budget or service level. This module plans many products together
with per-product lead times and an order pipeline, joint supplier fees and
minimum order values, a shared budget, shared space per zone, fill-rate
targets and rolling re-planning. It does not change or wrap that function.

Money is in integer cents, stock in whole units and time in whole days from
today (day 0, before the shop opens). The solver is SciPy's ``milp`` (HiGHS),
installed by ``lightbulb-sdk[workflow-learning]``. Every plan carries the solver
status and ``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

__all__ = [
    "ReorderPlan",
    "StockItem",
    "Supplier",
    "demand_paths",
    "min_max_orders",
    "plan_reorders",
    "simulate_inventory",
]

MAX_ITEMS = 100
MAX_DAYS = 60
MAX_SCENARIOS = 500
MAX_VARIABLES = 400_000
APPROVAL_NOTE = "Proposal for human approval; it does not place any order."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use reorder planning.") from exc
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
class Supplier:
    """A supplier: orders placed on one of ``order_days`` arrive ``lead_days``
    later, before opening. Each order day with any order pays ``order_fee_cents``
    once (a delivery fee shared by every product on it) and must reach
    ``min_order_cents``."""

    ref: str
    lead_days: int
    order_days: tuple[int, ...]
    order_fee_cents: int = 0
    min_order_cents: int = 0

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("supplier ref required")
        _whole(self.lead_days, "lead_days")
        object.__setattr__(self, "order_days", tuple(sorted(set(self.order_days))))
        for d in self.order_days:
            _whole(d, "order day")
        _whole(self.order_fee_cents, "order_fee_cents")
        _whole(self.min_order_cents, "min_order_cents")


@dataclass(frozen=True)
class StockItem:
    """One product. ``on_hand`` units are in stock this morning and
    ``on_order`` holds (arrival day, units) already ordered. Selling a unit
    earns ``price_cents``; a unit wanted but not in stock also costs
    ``goodwill_cents`` (a customer who may not come back), on top of the sale.
    ``space`` is the storage one unit takes in its ``zone``."""

    ref: str
    supplier: str
    unit_cost_cents: int
    price_cents: int
    case_size: int
    goodwill_cents: int = 0
    holding_cents_per_unit_day: float = 0.0
    zone: str | None = None
    space: float = 1.0
    on_hand: int = 0
    on_order: tuple[tuple[int, int], ...] = ()
    min_cases: int = 0
    max_cases: int = 200

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("item ref required")
        _whole(self.unit_cost_cents, "unit_cost_cents")
        _whole(self.case_size, "case_size", minimum=1)
        _whole(self.price_cents, "price_cents")
        _whole(self.goodwill_cents, "goodwill_cents")
        if self.price_cents + self.goodwill_cents < self.unit_cost_cents:
            raise ValueError(f"{self.ref}: price plus goodwill must cover the unit cost (otherwise keeping stock beats selling it)")
        _finite(self.holding_cents_per_unit_day, "holding_cents_per_unit_day", minimum=0)
        _finite(self.space, "space", minimum=0)
        _whole(self.on_hand, "on_hand")
        object.__setattr__(self, "on_order", tuple((int(d), int(u)) for d, u in self.on_order))
        for d, u in self.on_order:
            _whole(d, "arrival day")
            _whole(u, "units on order")
        _whole(self.min_cases, "min_cases")
        _whole(self.max_cases, "max_cases", minimum=max(1, self.min_cases))


def _check(items, suppliers, horizon):
    _whole(horizon, "horizon", minimum=1)
    if horizon > MAX_DAYS:
        raise ValueError(f"horizon is limited to {MAX_DAYS} days")
    if not items or len(items) > MAX_ITEMS:
        raise ValueError(f"provide between 1 and {MAX_ITEMS} items")
    if any(not isinstance(i, StockItem) for i in items) or any(not isinstance(s, Supplier) for s in suppliers):
        raise ValueError("items must be StockItem and suppliers Supplier objects")
    by = {s.ref: s for s in suppliers}
    if len(by) != len(suppliers) or len({i.ref for i in items}) != len(items):
        raise ValueError("duplicate supplier or item ref")
    for i in items:
        if i.supplier not in by:
            raise ValueError(f"{i.ref} names unknown supplier {i.supplier}")
    return by


def _check_demand(demand, items, horizon, name="demand"):
    if set(demand) != {i.ref for i in items}:
        raise ValueError(f"{name} must give every item, and only the items")
    out = {}
    for ref, row in demand.items():
        row = list(row)
        if len(row) != horizon:
            raise ValueError(f"{name}[{ref}] needs one value per day")
        out[ref] = [_whole(v, f"{name}[{ref}]") for v in row]
    return out


def demand_paths(
    forecast: Mapping[str, Sequence[float]],
    errors: Sequence[Sequence[Mapping[str, tuple[float, float]]]],
    *,
    horizon: int,
    scenarios: int = 50,
    seed: int = 0,
) -> list[dict[str, list[int]]]:
    """Equally likely demand paths for every product.

    ``forecast[item][t]`` is the predicted demand on day t. ``errors`` holds
    held-out weeks; each week is a list of days, each day a mapping item ->
    (predicted, actual) on a day the forecaster never trained on. Path k picks
    one week, then for every day t takes a day of that week (day t modulo the
    week's length) and scales every product's forecast by that day's
    actual / predicted (0.5 is added to both, so a zero prediction stays
    finite). Products that were high or low together stay together, and a busy
    week stays busy. Results are whole units. Deterministic for a given seed.
    """
    import numpy as np

    _whole(horizon, "horizon", minimum=1)
    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS or horizon > MAX_DAYS:
        raise ValueError("scenario or day budget exceeded")
    if not forecast:
        raise ValueError("provide a forecast")
    refs = list(forecast)
    fc = {r: [_finite(v, f"forecast[{r}]", minimum=0) for v in forecast[r]] for r in refs}
    if any(len(v) != horizon for v in fc.values()):
        raise ValueError("every forecast needs one value per day")
    weeks = []
    for week in errors:
        days = []
        for day in week:
            if set(day) != set(refs):
                raise ValueError("each error day must cover exactly the forecast items")
            days.append({r: (_finite(day[r][1], "actual", minimum=0) + 0.5)
                         / (_finite(day[r][0], "predicted", minimum=0) + 0.5) for r in refs})
        if not days:
            raise ValueError("each error week needs at least one day")
        weeks.append(days)
    if not weeks:
        raise ValueError("provide at least one week of held-out errors")
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        week = weeks[int(rng.integers(len(weeks)))]
        out.append({r: [max(0, int(round(fc[r][t] * week[t % len(week)][r]))) for t in range(horizon)] for r in refs})
    return out


def min_max_orders(items: Sequence[StockItem], *, levels: Mapping[str, tuple[int, int]]) -> dict[str, int]:
    """The incumbent min/max rule for today: when stock on hand plus on order
    is at or below the minimum, order whole cases up to the maximum (at least
    ``min_cases``); otherwise order nothing."""
    out = {}
    for i in items:
        lo, hi = levels[i.ref]
        position = i.on_hand + sum(u for _, u in i.on_order)
        cases = 0
        if position <= lo:
            cases = min(i.max_cases, max(i.min_cases, math.ceil(max(0, hi - position) / i.case_size)))
        out[i.ref] = cases
    return out


def simulate_inventory(
    items: Sequence[StockItem],
    suppliers: Sequence[Supplier],
    orders: Mapping[str, Mapping[int, int]],
    demand: Mapping[str, Sequence[int]],
    *,
    horizon: int,
    capacity: Mapping[str, float] | None = None,
    overflow_cents_per_space_day: float = 0.0,
) -> dict:
    """Replay an order schedule against one demand path, day by day.

    ``orders[item][day]`` is cases ordered that day (only on the supplier's
    order days). Each morning deliveries arrive (on-order units and orders
    placed lead_days earlier); stock then sells, sales = min(demand, stock);
    what is left is held overnight. Space over a zone's capacity after the
    morning delivery is overflow. ``profit_cents`` is the quantity
    :func:`plan_reorders` maximises in expectation:

        revenue - purchases - fees - holding - goodwill x lost units - overflow + closing stock at cost

    ``closing`` and ``pipeline`` (arrivals after the horizon, as days from the
    end) let the next plan start where this one stops.
    """
    by = _check(items, suppliers, horizon)
    dem = _check_demand(demand, items, horizon)
    cap = dict(capacity or {})
    pen = _finite(overflow_cents_per_space_day, "overflow_cents_per_space_day", minimum=0)
    arrive = {i.ref: [0] * horizon for i in items}
    pipeline = {i.ref: [] for i in items}
    for i in items:
        for d, u in i.on_order:
            (arrive[i.ref].__setitem__(d, arrive[i.ref][d] + u) if d < horizon else pipeline[i.ref].append((d - horizon, u)))
    purchases = fees = 0
    for i in items:
        s = by[i.supplier]
        for d, cases in (orders.get(i.ref) or {}).items():
            _whole(d, "order day")
            _whole(cases, "cases")
            if not cases:
                continue
            if d not in s.order_days or d >= horizon:
                raise ValueError(f"{i.ref} can only be ordered on {s.ref}'s order days inside the horizon")
            units = cases * i.case_size
            purchases += units * i.unit_cost_cents
            t = d + s.lead_days
            if t < horizon:
                arrive[i.ref][t] += units
            else:
                pipeline[i.ref].append((t - horizon, units))
    spend_by_day = {}
    for s in suppliers:
        for d in s.order_days:
            spend = sum(cases * i.case_size * i.unit_cost_cents for i in items if i.supplier == s.ref
                        for dd, cases in (orders.get(i.ref) or {}).items() if dd == d)
            if spend:
                fees += s.order_fee_cents
                spend_by_day[d] = spend_by_day.get(d, 0) + spend
                if spend < s.min_order_cents:
                    raise ValueError(f"order to {s.ref} on day {d} is below its minimum")
    stock = {i.ref: i.on_hand for i in items}
    sold = {i.ref: 0 for i in items}
    sold_by_day = {i.ref: [] for i in items}
    lost = {i.ref: 0 for i in items}
    holding = overflow = 0.0
    morning = {i.ref: [] for i in items}
    for t in range(horizon):
        for i in items:
            stock[i.ref] += arrive[i.ref][t]
            morning[i.ref].append(stock[i.ref])
        for z, c in cap.items():
            used = sum(i.space * stock[i.ref] for i in items if i.zone == z)
            overflow += max(0.0, used - c)
        for i in items:
            s = min(stock[i.ref], dem[i.ref][t])
            sold[i.ref] += s
            sold_by_day[i.ref].append(s)
            lost[i.ref] += dem[i.ref][t] - s
            stock[i.ref] -= s
            holding += i.holding_cents_per_unit_day * stock[i.ref]
    revenue = sum(sold[i.ref] * i.price_cents for i in items)
    goodwill = sum(lost[i.ref] * i.goodwill_cents for i in items)
    closing_value = sum(stock[i.ref] * i.unit_cost_cents for i in items)
    wanted = {i.ref: sum(dem[i.ref]) for i in items}
    return {"sold": sold, "sold_by_day": sold_by_day, "lost_units": lost, "fill_rate": {r: (sold[r] / wanted[r] if wanted[r] else 1.0) for r in sold},
            "revenue_cents": revenue, "purchases_cents": purchases, "fees_cents": fees, "holding_cents": holding,
            "goodwill_cents": goodwill, "closing_value_cents": closing_value,
            "overflow_space_days": overflow, "overflow_cents": pen * overflow, "spend_by_day": spend_by_day,
            "closing": dict(stock), "pipeline": {r: sorted(v) for r, v in pipeline.items()}, "morning_stock": morning,
            "profit_cents": revenue - purchases - fees - holding - goodwill - pen * overflow + closing_value}


@dataclass(frozen=True)
class ReorderPlan:
    status: str
    cases: dict[str, dict[int, int]] | None
    orders_today: dict[str, int] | None
    expected_profit_cents: float | None
    purchases_cents: int | None
    fees_cents: int | None
    expected_lost_units: dict[str, float] | None
    expected_fill_rate: dict[str, float] | None
    stockout_share: dict[str, float] | None
    expected_overflow_space_days: float | None
    scenarios: int
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_reorders(
    items: Sequence[StockItem],
    suppliers: Sequence[Supplier],
    demand: Sequence[Mapping[str, Sequence[int]]],
    *,
    horizon: int,
    capacity: Mapping[str, float] | None = None,
    max_spend_cents_per_day: int | None = None,
    fill_rate: Mapping[str, float] | None = None,
    overflow_cents_per_space_day: float = 10_000.0,
    time_limit_seconds: float = 60.0,
) -> ReorderPlan:
    """Choose whole cases per product per order day, maximising expected profit over scenarios.

    Decision: n_it integer cases of item i ordered on day t (one of its
    supplier's order days, arriving t + L_i < horizon); y_st = 1 if supplier s
    is ordered from on day t. In scenario k with demand d_ikt, on-hand stock
    I_ikt >= 0 and sales s_ikt <= d_ikt satisfy

        I_ikt = I_ik(t-1) + q_i n_i(t-L_i) + pipeline_it - s_ikt      (I_ik(-1) = on hand)

    Objective (cents), with r price, c cost, g goodwill, h holding, o overflow:

        max (1/K) sum_ikt [(r_i + g_i) s_ikt - h_i I_ikt] - sum_it c_i q_i n_it - sum_st fee_s y_st
            - (1/K) sum_zkt o v_zkt + (1/K) sum_ik c_i I_ik(H-1)

    (the goodwill of a lost sale is g_i (d_ikt - s_ikt); its constant part is
    dropped).

    Constraints: min_cases_i y_st <= n_it <= max_cases_i y_st; supplier spend
    on day t >= min_order_s y_st; total spend on day t <= max_spend_cents_per_day
    (one budget shared by every product and supplier); per zone, space after the
    morning delivery sum_i space_i (I_ik(t-1) + arrivals_it) <= capacity_z + v_zkt;
    with ``fill_rate`` beta_i: sum_kt s_ikt >= beta_i sum_kt d_ikt (a service
    level on expected sales over the horizon; INFEASIBLE when stock and the
    pipeline cannot reach it). Selling never pays less than keeping the unit
    (price plus goodwill covers its cost, and holding costs), so at the optimum
    every unit in stock that is wanted is sold, exactly as simulate_inventory
    assumes. A two-stage stochastic MILP solved exactly (to HiGHS's default MIP
    gap). The plan is a proposal for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    by = _check(items, suppliers, horizon)
    H = horizon
    if not demand or len(demand) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} demand scenarios")
    D = np.array([[_check_demand(sc, items, H, "demand scenario")[i.ref] for i in items] for sc in demand], float)
    K, N = D.shape[0], len(items)
    cap = {z: _finite(c, f"capacity[{z}]", minimum=0) for z, c in (capacity or {}).items()}
    if max_spend_cents_per_day is not None:
        _whole(max_spend_cents_per_day, "max_spend_cents_per_day")
    beta = {}
    for ref, b in (fill_rate or {}).items():
        if ref not in {i.ref for i in items}:
            raise ValueError(f"fill_rate names unknown item {ref}")
        beta[ref] = _finite(b, f"fill_rate[{ref}]", minimum=0, maximum=1)
    pen = _finite(overflow_cents_per_space_day, "overflow_cents_per_space_day", minimum=0)
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)

    # order decisions: (item, day) where the order arrives inside the horizon
    ns = [(a, t) for a, i in enumerate(items) for t in by[i.supplier].order_days if t + by[i.supplier].lead_days < H]
    ys = sorted({(i.supplier, t) for a, t in ns for i in (items[a],)})
    zones = sorted(cap)
    pipe = np.zeros((N, H))
    for a, i in enumerate(items):
        for d, u in i.on_order:
            if d < H:
                pipe[a, d] += u
    n0 = 0
    y0 = len(ns)
    i0 = y0 + len(ys)
    s0 = i0 + N * K * H
    v0 = s0 + N * K * H
    nv = v0 + len(zones) * K * H
    if nv > MAX_VARIABLES:
        raise ValueError("plan too large; shorten the horizon or use fewer scenarios")
    Iv = lambda a, k, t: i0 + (a * K + k) * H + t  # noqa: E731
    Sv = lambda a, k, t: s0 + (a * K + k) * H + t  # noqa: E731
    Vv = lambda z, k, t: v0 + (z * K + k) * H + t  # noqa: E731
    yidx = {key: y0 + j for j, key in enumerate(ys)}

    obj = np.zeros(nv)
    lower, upper = np.zeros(nv), np.full(nv, np.inf)
    integrality = np.zeros(nv, dtype=int)
    for j, (a, t) in enumerate(ns):
        i = items[a]
        obj[j] = i.unit_cost_cents * i.case_size
        upper[j] = i.max_cases
        integrality[j] = 1
    for (s, t), j in yidx.items():
        obj[j] = by[s].order_fee_cents
        upper[j] = 1
        integrality[j] = 1
    for a, i in enumerate(items):
        for k in range(K):
            for t in range(H):
                obj[Iv(a, k, t)] = i.holding_cents_per_unit_day / K
                obj[Sv(a, k, t)] = -(i.price_cents + i.goodwill_cents) / K
                upper[Sv(a, k, t)] = D[k, a, t]
            obj[Iv(a, k, H - 1)] -= i.unit_cost_cents / K
    obj[v0:] = pen / K

    rows, cols, vals, lb, ub = [], [], [], [], []

    def row(entries, low, high):
        r = len(lb)
        for col, val in entries:
            rows.append(r)
            cols.append(col)
            vals.append(val)
        lb.append(low)
        ub.append(high)

    arrivals = {}  # (item, day) -> order variable arriving that morning
    for j, (a, t) in enumerate(ns):
        arrivals[(a, t + by[items[a].supplier].lead_days)] = j
    for j, (a, t) in enumerate(ns):  # link cases to the supplier's order and its minimum per item
        i, y = items[a], yidx[(items[a].supplier, t)]
        row([(j, 1.0), (y, -float(i.max_cases))], -np.inf, 0.0)
    zs = []  # per-item minimum cases needs its own binary
    for j, (a, t) in enumerate(ns):
        if items[a].min_cases:
            zs.append(j)
    if zs:
        z0 = nv
        extra = len(zs)
        obj = np.concatenate([obj, np.zeros(extra)])
        lower = np.concatenate([lower, np.zeros(extra)])
        upper = np.concatenate([upper, np.ones(extra)])
        integrality = np.concatenate([integrality, np.ones(extra, dtype=int)])
        for q, j in enumerate(zs):
            a, t = ns[j]
            i = items[a]
            row([(j, 1.0), (z0 + q, -float(i.min_cases))], 0.0, np.inf)
            row([(j, 1.0), (z0 + q, -float(i.max_cases))], -np.inf, 0.0)
        nv += extra
    for (s, t), y in yidx.items():  # supplier minimum order value
        mine = [(j, float(items[a].unit_cost_cents * items[a].case_size)) for j, (a, tt) in enumerate(ns)
                if tt == t and items[a].supplier == s]
        if by[s].min_order_cents:
            row(mine + [(y, -float(by[s].min_order_cents))], 0.0, np.inf)
    if max_spend_cents_per_day is not None:  # one budget shared by every product
        for t in sorted({t for _, t in ns}):
            row([(j, float(items[a].unit_cost_cents * items[a].case_size)) for j, (a, tt) in enumerate(ns) if tt == t],
                -np.inf, float(max_spend_cents_per_day))
    for a, i in enumerate(items):
        for k in range(K):
            for t in range(H):
                # I_akt - I_ak(t-1) + S_akt - q n(arriving t) = pipeline_at (+ on hand at t=0)
                entries = [(Iv(a, k, t), 1.0), (Sv(a, k, t), 1.0)]
                if t:
                    entries.append((Iv(a, k, t - 1), -1.0))
                if (a, t) in arrivals:
                    entries.append((arrivals[(a, t)], -float(i.case_size)))
                rhs = pipe[a, t] + (i.on_hand if t == 0 else 0)
                row(entries, float(rhs), float(rhs))
                # sold from stock: S_akt <= I_ak(t-1) + arrivals  is implied by I_akt >= 0
    for zi, zname in enumerate(zones):  # shared space after the morning delivery
        members = [a for a, i in enumerate(items) if i.zone == zname]
        for k in range(K):
            for t in range(H):
                entries, rhs = [(Vv(zi, k, t), -1.0)], cap[zname]
                for a in members:
                    i = items[a]
                    if t:
                        entries.append((Iv(a, k, t - 1), i.space))
                    else:
                        rhs -= i.space * i.on_hand
                    rhs -= i.space * pipe[a, t]
                    if (a, t) in arrivals:
                        entries.append((arrivals[(a, t)], i.space * i.case_size))
                row(entries, -np.inf, float(rhs))
    for a, i in enumerate(items):  # fill-rate service level over the whole horizon
        # (over the whole horizon, not only the days a new order can reach: a window would reward holding stock
        # back before it, which no shop does; when early days are already short this can make the plan INFEASIBLE)
        want = float(D[:, a, :].sum())
        if i.ref in beta and want > 0:
            row([(Sv(a, k, t), 1.0) for k in range(K) for t in range(H)], beta[i.ref] * want, np.inf)

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), nv)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return ReorderPlan(status, None, None, None, None, None, None, None, None, None, K)
    x = result.x
    cases = {i.ref: {} for i in items}
    for j, (a, t) in enumerate(ns):
        c = int(round(x[j]))
        if c:
            cases[items[a].ref][t] = c
    outs = [simulate_inventory(items, suppliers, cases, {i.ref: D[k, a].astype(int).tolist() for a, i in enumerate(items)},
                               horizon=H, capacity=cap, overflow_cents_per_space_day=pen) for k in range(K)]
    wanted = {i.ref: float(D[:, a, :].sum()) for a, i in enumerate(items)}
    got = {i.ref: float(sum(o["sold"][i.ref] for o in outs)) for i in items}
    return ReorderPlan(
        status, cases, {i.ref: cases[i.ref].get(0, 0) for i in items},
        expected_profit_cents=float(np.mean([o["profit_cents"] for o in outs])),
        purchases_cents=outs[0]["purchases_cents"], fees_cents=outs[0]["fees_cents"],
        expected_lost_units={i.ref: float(np.mean([o["lost_units"][i.ref] for o in outs])) for i in items},
        expected_fill_rate={i.ref: (got[i.ref] / wanted[i.ref] if wanted[i.ref] else 1.0) for i in items},
        stockout_share={i.ref: float(np.mean([o["lost_units"][i.ref] > 0 for o in outs])) for i in items},
        expected_overflow_space_days=float(np.mean([o["overflow_space_days"] for o in outs])),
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
