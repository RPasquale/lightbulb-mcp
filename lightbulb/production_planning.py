"""Production Planning Golden Loop: learned demand feeding exact discrete plans.

The loop for a small maker (a bakery, a kitchen, a print shop):

1. learn demand with :mod:`lightbulb.learning` (or any forecaster) and keep a
   calibration window of (predicted, actual) days the model never trained on;
2. :func:`demand_scenarios` turns today's forecast plus those calibration days
   into equally weighted demand scenarios, one per calibration day, so the
   uncertainty (and the way products rise and fall together) comes from data;
3. :func:`plan_production` chooses whole batches that maximise expected profit
   across the scenarios under hard resource limits (oven minutes, staff
   minutes, flour, fridge space) and optional per-product fill targets;
4. :func:`plan_roster`, :func:`plan_ingredient_order` and
   :func:`plan_delivery_slots` turn the plan into shifts, a supplier order and
   delivery assignments, each an exact mixed-integer program;
5. a person approves the plan; nothing here buys, schedules, messages or pays.
   :func:`realized_profit` scores any plan against what actually sold, so the
   loop can be compared with the incumbent rule on held-out days.

All solvers use SciPy's ``milp`` (HiGHS), installed by
``lightbulb-sdk[workflow-learning]``. Every result carries the solver status
and ``external_action_authorized=False``: a plan is a proposal for a person.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Mapping, Sequence

__all__ = [
    "DeliveryOrder",
    "DeliveryPlan",
    "DeliverySlot",
    "IngredientOrderPlan",
    "Product",
    "ProductionPlan",
    "RosterPlan",
    "RosterShift",
    "RosterWorker",
    "demand_scenarios",
    "duration_upper_bound",
    "plan_delivery_slots",
    "plan_ingredient_order",
    "plan_production",
    "plan_roster",
    "realized_profit",
]

MAX_ITEMS = 200
MAX_SCENARIOS = 500
APPROVAL_NOTE = "Proposal for human approval; it does not order, schedule, message or pay."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError(
            "Install lightbulb-sdk[workflow-learning] to use production planning."
        ) from exc
    return np, Bounds, LinearConstraint, milp


def _conformal(errors, alpha):
    # Imported on use: lightbulb.learning needs the optional numpy/scipy/scikit-learn extra,
    # and importing this module must not.
    try:
        from .learning.models import conformal
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError(
            "Install lightbulb-sdk[workflow-learning] to use production planning."
        ) from exc
    return conformal(errors, alpha)


def _finite(value, name, *, minimum=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    return float(value)


def _whole(value, name, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer of at least {minimum}")
    return value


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


def _solve(c, constraints, integrality, lower, upper, time_limit):
    np, Bounds, LinearConstraint, milp = _require_scipy()
    _finite(time_limit, "time_limit_seconds", minimum=0.01)
    rows = [LinearConstraint(np.asarray(a, float), lb, ub) for a, lb, ub in constraints if len(a)]
    return milp(
        c=np.asarray(c, float),
        constraints=rows,
        integrality=np.asarray(integrality),
        bounds=Bounds(np.asarray(lower, float), np.asarray(upper, float)),
        options={"time_limit": float(time_limit), "presolve": True},
    )


# --------------------------------------------------------------------------- demand


def demand_scenarios(
    forecast: Mapping[str, float],
    calibration: Sequence[Mapping[str, tuple[float, float]]],
    *,
    error: str = "multiplicative",
) -> list[dict[str, int]]:
    """One whole-unit demand scenario per calibration day.

    ``calibration`` holds days the forecaster did not train on, each a mapping
    product -> (predicted, actual). Scenario k applies day k's error to today's
    forecast for every product at once, so products that were high or low
    together stay together. ``multiplicative`` scales by actual/predicted
    (predicted must be positive); ``additive`` adds actual - predicted.
    Scenarios are equally likely; results are rounded and floored at zero.
    This is an empirical (residual-resampling) model of uncertainty: it assumes
    the calibration days are exchangeable with the day being planned.
    """
    if error not in ("multiplicative", "additive"):
        raise ValueError("error must be 'multiplicative' or 'additive'")
    if not forecast or not calibration:
        raise ValueError("provide a forecast and at least one calibration day")
    if len(calibration) > MAX_SCENARIOS or len(forecast) > MAX_ITEMS:
        raise ValueError("scenario or product budget exceeded")
    for ref, value in forecast.items():
        if not isinstance(ref, str) or not ref:
            raise ValueError("products need names")
        _finite(value, f"forecast[{ref}]", minimum=0)
    scenarios = []
    for day in calibration:
        if set(day) != set(forecast):
            raise ValueError("each calibration day must cover exactly the forecast products")
        scenario = {}
        for ref, f in forecast.items():
            predicted, actual = day[ref]
            predicted = _finite(predicted, "predicted", minimum=0)
            actual = _finite(actual, "actual", minimum=0)
            if error == "multiplicative":
                if predicted <= 0:
                    raise ValueError("multiplicative errors need positive predictions")
                value = f * actual / predicted
            else:
                value = f + actual - predicted
            scenario[ref] = max(0, int(round(value)))
        scenarios.append(scenario)
    return scenarios


def duration_upper_bound(history: Sequence[float], *, alpha: float = 0.1) -> float | None:
    """Split-conformal one-sided upper bound for the next duration.

    Returns the ceil((n+1)(1-alpha))-th smallest observation, which covers one
    new exchangeable duration with probability at least 1-alpha, or None when
    the history is too short to support that level.
    """
    if not 0 < alpha < 1:
        raise ValueError("alpha must be in (0, 1)")
    values = [_finite(v, "duration", minimum=0) for v in history]
    return _conformal(values, alpha) if values else None


# --------------------------------------------------------------------------- production


@dataclass(frozen=True)
class Product:
    """One sellable item made in whole batches.

    Money is in cents per unit. ``uses`` maps a resource name to the amount one
    batch consumes (e.g. ``{"oven_minutes": 18, "staff_minutes": 25,
    "flour_g": 2400}``). ``salvage_cents`` is what an unsold unit recovers
    (day-old price, staff meal = 0). ``min_fill`` is an optional hard target:
    the share of scenarios in which the plan must cover all demand.
    """

    ref: str
    price_cents: int
    unit_cost_cents: int
    batch_size: int
    uses: Mapping[str, float] = field(default_factory=dict)
    salvage_cents: int = 0
    max_batches: int = 50
    min_batches: int = 0
    min_fill: float | None = None

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("product ref required")
        for name in ("price_cents", "unit_cost_cents", "salvage_cents"):
            _whole(getattr(self, name), name)
        _whole(self.batch_size, "batch_size", minimum=1)
        _whole(self.max_batches, "max_batches", minimum=0)
        _whole(self.min_batches, "min_batches", minimum=0)
        if self.min_batches > self.max_batches:
            raise ValueError("min_batches exceeds max_batches")
        if self.salvage_cents > self.price_cents:
            raise ValueError("salvage cannot exceed price")
        if self.min_fill is not None and not 0 < self.min_fill <= 1:
            raise ValueError("min_fill must be in (0, 1]")
        object.__setattr__(self, "uses", dict(self.uses))
        for key, value in self.uses.items():
            if not isinstance(key, str) or not key:
                raise ValueError("resource names required")
            _finite(value, f"uses[{key}]", minimum=0)


@dataclass(frozen=True)
class ProductionPlan:
    status: str
    batches: dict[str, int] | None
    units: dict[str, int] | None
    expected_profit_cents: float | None
    expected_sold: dict[str, float] | None
    expected_leftover: dict[str, float] | None
    fill_rate: dict[str, float] | None
    resources: dict[str, dict[str, float]] | None
    scenarios: int
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_production(
    products: Sequence[Product],
    scenarios: Sequence[Mapping[str, int]],
    *,
    capacity: Mapping[str, float],
    time_limit_seconds: float = 30.0,
) -> ProductionPlan:
    """Maximise expected profit over equally likely demand scenarios.

    Decision: whole batches x_p (units q_p = batch_size_p * x_p). For each
    scenario k, sales s_pk <= min(demand_pk, q_p). Objective (cents):

        max  sum_p (salvage_p - cost_p) q_p + (1/K) sum_pk (price_p - salvage_p) s_pk

    Hard constraints: sum_p uses_pr x_p <= capacity_r for every resource r;
    min_batches_p <= x_p <= max_batches_p; and for products with ``min_fill``
    a binary z_pk marks covered scenarios (q_p >= demand_pk z_pk) with
    sum_k z_pk >= ceil(min_fill * K). This is the sample-average newsvendor
    with shared capacity, solved exactly (to HiGHS's default MIP gap).
    """
    np, *_ = _require_scipy()
    if not products or not scenarios:
        raise ValueError("provide products and at least one demand scenario")
    if len(products) > MAX_ITEMS or len(scenarios) > MAX_SCENARIOS:
        raise ValueError("product or scenario budget exceeded")
    refs = [p.ref for p in products]
    if len(set(refs)) != len(refs):
        raise ValueError("duplicate product ref")
    for name, value in capacity.items():
        _finite(value, f"capacity[{name}]", minimum=0)
    unknown = {r for p in products for r in p.uses} - set(capacity)
    if unknown:
        raise ValueError(f"no capacity given for resources: {sorted(unknown)}")
    demand = np.zeros((len(products), len(scenarios)))
    for k, scenario in enumerate(scenarios):
        if set(scenario) != set(refs):
            raise ValueError("each scenario must give demand for exactly the planned products")
        for i, ref in enumerate(refs):
            demand[i, k] = _whole(scenario[ref], f"demand[{ref}]")

    P, K = len(products), len(scenarios)
    fill = [i for i, p in enumerate(products) if p.min_fill is not None]
    nx, ns, nz = P, P * K, len(fill) * K
    n = nx + ns + nz
    sidx = lambda i, k: nx + i * K + k  # noqa: E731
    zidx = lambda j, k: nx + ns + j * K + k  # noqa: E731

    c = np.zeros(n)
    for i, p in enumerate(products):
        c[i] = -(p.salvage_cents - p.unit_cost_cents) * p.batch_size
        for k in range(K):
            c[sidx(i, k)] = -(p.price_cents - p.salvage_cents) / K
    lower = np.zeros(n)
    upper = np.zeros(n)
    integrality = np.zeros(n, dtype=int)
    for i, p in enumerate(products):
        lower[i], upper[i], integrality[i] = p.min_batches, p.max_batches, 1
        for k in range(K):
            upper[sidx(i, k)] = demand[i, k]
    for j in range(len(fill)):
        for k in range(K):
            upper[zidx(j, k)], integrality[zidx(j, k)] = 1, 1

    constraints = []
    # sales cannot exceed what was made: s_pk - b_p x_p <= 0
    a = np.zeros((ns, n))
    for i, p in enumerate(products):
        for k in range(K):
            a[i * K + k, sidx(i, k)] = 1
            a[i * K + k, i] = -p.batch_size
    constraints.append((a, -np.inf, 0))
    resources = sorted({r for p in products for r in p.uses})
    if resources:
        a = np.zeros((len(resources), n))
        for r, name in enumerate(resources):
            for i, p in enumerate(products):
                a[r, i] = p.uses.get(name, 0.0)
        constraints.append((a, -np.inf, np.array([capacity[r] for r in resources], float)))
    if fill:
        cover = np.zeros((nz, n))
        count = np.zeros((len(fill), n))
        need = []
        for j, i in enumerate(fill):
            p = products[i]
            for k in range(K):
                # b_p x_p - d_pk z_pk >= 0
                cover[j * K + k, i] = p.batch_size
                cover[j * K + k, zidx(j, k)] = -demand[i, k]
                count[j, zidx(j, k)] = 1
            need.append(math.ceil(p.min_fill * K - 1e-9))
        constraints.append((cover, 0, np.inf))
        constraints.append((count, np.array(need, float), np.inf))

    result = _solve(c, constraints, integrality, lower, upper, time_limit_seconds)
    status, usable = _status(result)
    if not usable:
        return ProductionPlan(status, None, None, None, None, None, None, None, K)
    x = result.x
    batches = {ref: int(round(x[i])) for i, ref in enumerate(refs)}
    units = {p.ref: batches[p.ref] * p.batch_size for p in products}
    sold = {ref: float(np.minimum(demand[i], units[ref]).mean()) for i, ref in enumerate(refs)}
    leftover = {ref: units[ref] - sold[ref] for ref in refs}
    fill_rate = {ref: float((demand[i] <= units[ref]).mean()) for i, ref in enumerate(refs)}
    profit = sum(
        p.price_cents * sold[p.ref] + p.salvage_cents * leftover[p.ref] - p.unit_cost_cents * units[p.ref]
        for p in products
    )
    used = {
        r: {
            "used": float(sum(p.uses.get(r, 0.0) * batches[p.ref] for p in products)),
            "capacity": float(capacity[r]),
        }
        for r in resources
    }
    for r in used.values():
        r["slack"] = r["capacity"] - r["used"]
    return ProductionPlan(
        status, batches, units, float(profit), sold, leftover, fill_rate, used, K,
        mip_gap=float(getattr(result, "mip_gap", 0.0) or 0.0),
    )


def realized_profit(
    products: Sequence[Product], units: Mapping[str, int], actual: Mapping[str, int]
) -> dict:
    """Score a made quantity against what customers actually wanted that day."""
    total = waste = short = 0.0
    lines = {}
    for p in products:
        made, wanted = _whole(units[p.ref], "units"), _whole(actual[p.ref], "actual")
        sold = min(made, wanted)
        profit = p.price_cents * sold + p.salvage_cents * (made - sold) - p.unit_cost_cents * made
        lines[p.ref] = {"made": made, "wanted": wanted, "sold": sold,
                        "leftover": made - sold, "short": wanted - sold, "profit_cents": profit}
        total += profit
        waste += made - sold
        short += wanted - sold
    return {"profit_cents": total, "leftover_units": waste, "short_units": short, "lines": lines}


# --------------------------------------------------------------------------- roster


@dataclass(frozen=True)
class RosterShift:
    """A fixed interval in minutes from the start of the planning horizon."""

    ref: str
    start: int
    end: int
    required: int = 1
    skills: frozenset[str] = frozenset()

    def __post_init__(self):
        if not self.ref:
            raise ValueError("shift ref required")
        _whole(self.start, "start")
        _whole(self.end, "end", minimum=1)
        _whole(self.required, "required", minimum=0)
        if self.end <= self.start:
            raise ValueError("shift end must follow start")
        object.__setattr__(self, "skills", frozenset(self.skills))


@dataclass(frozen=True)
class RosterWorker:
    ref: str
    hourly_cents: int
    max_minutes: int
    available: frozenset[str]
    skills: frozenset[str] = frozenset()
    rest_minutes: int = 0

    def __post_init__(self):
        if not self.ref:
            raise ValueError("worker ref required")
        _whole(self.hourly_cents, "hourly_cents")
        _whole(self.max_minutes, "max_minutes")
        _whole(self.rest_minutes, "rest_minutes")
        object.__setattr__(self, "available", frozenset(self.available))
        object.__setattr__(self, "skills", frozenset(self.skills))


@dataclass(frozen=True)
class RosterPlan:
    status: str
    assignments: dict[str, list[str]] | None
    cost_cents: float | None
    changes: int | None
    uncovered: dict[str, int] | None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_roster(
    workers: Sequence[RosterWorker],
    shifts: Sequence[RosterShift],
    *,
    previous: Mapping[str, Sequence[str]] | None = None,
    change_penalty_cents: int = 0,
    uncovered_penalty_cents: int | None = None,
    time_limit_seconds: float = 30.0,
) -> RosterPlan:
    """Minimum-cost shift assignment with exact coverage rules.

    Binary y_ws = worker w works shift s. Hard constraints: only available,
    skilled workers; each worker within max_minutes; no worker on two shifts
    that overlap once their rest_minutes are added. Coverage: sum_w y_ws >=
    required_s, or, with ``uncovered_penalty_cents``, an integer gap u_s that
    costs that much per missing person (so a sick call yields the cheapest
    honest roster instead of "infeasible").

    ``previous`` (shift -> workers) with ``change_penalty_cents`` prices every
    removed previous assignment and every new one, so a re-plan after a sick
    call moves as few people as the arithmetic allows.
    """
    np, *_ = _require_scipy()
    if not workers or not shifts:
        raise ValueError("provide workers and shifts")
    if len(workers) * len(shifts) > 20000:
        raise ValueError("roster size budget exceeded")
    shift_refs = [s.ref for s in shifts]
    worker_refs = [w.ref for w in workers]
    if len(set(shift_refs)) != len(shifts) or len(set(worker_refs)) != len(workers):
        raise ValueError("worker and shift refs must be unique")
    if any(w.available - set(shift_refs) for w in workers):
        raise ValueError("availability names an unknown shift")
    _whole(change_penalty_cents, "change_penalty_cents")
    previous = {k: set(v) for k, v in (previous or {}).items()}
    if set(previous) - set(shift_refs):
        raise ValueError("previous roster names an unknown shift")

    W, S = len(workers), len(shifts)
    soft = uncovered_penalty_cents is not None
    if soft:
        _whole(uncovered_penalty_cents, "uncovered_penalty_cents", minimum=1)
    n = W * S + (S if soft else 0)
    y = lambda w, s: w * S + s  # noqa: E731
    c = np.zeros(n)
    upper = np.zeros(n)
    changes_const = 0.0
    for w, worker in enumerate(workers):
        for s, shift in enumerate(shifts):
            minutes = shift.end - shift.start
            c[y(w, s)] = worker.hourly_cents * minutes / 60
            eligible = shift.ref in worker.available and shift.skills <= worker.skills
            upper[y(w, s)] = 1.0 if eligible else 0.0
            if change_penalty_cents:
                if worker.ref in previous.get(shift.ref, ()):
                    c[y(w, s)] -= change_penalty_cents  # keeping it avoids a change
                    changes_const += change_penalty_cents
                else:
                    c[y(w, s)] += change_penalty_cents
    if soft:
        for s in range(S):
            c[W * S + s] = uncovered_penalty_cents
            upper[W * S + s] = shifts[s].required
    constraints = []
    cover = np.zeros((S, n))
    for s in range(S):
        for w in range(W):
            cover[s, y(w, s)] = 1
        if soft:
            cover[s, W * S + s] = 1
    constraints.append((cover, np.array([s.required for s in shifts], float), np.inf))
    hours = np.zeros((W, n))
    for w in range(W):
        for s, shift in enumerate(shifts):
            hours[w, y(w, s)] = shift.end - shift.start
    constraints.append((hours, -np.inf, np.array([w.max_minutes for w in workers], float)))
    clash = []
    for w, worker in enumerate(workers):
        for a in range(S):
            for b in range(a + 1, S):
                sa, sb = shifts[a], shifts[b]
                if sa.end + worker.rest_minutes > sb.start and sb.end + worker.rest_minutes > sa.start:
                    row = np.zeros(n)
                    row[y(w, a)] = row[y(w, b)] = 1
                    clash.append(row)
    if clash:
        constraints.append((np.array(clash), -np.inf, 1))
    result = _solve(c, constraints, np.ones(n, dtype=int), np.zeros(n), upper, time_limit_seconds)
    status, usable = _status(result)
    if not usable:
        return RosterPlan(status, None, None, None, None)
    x = np.round(result.x).astype(int)
    assignments = {shift.ref: [workers[w].ref for w in range(W) if x[y(w, s)]] for s, shift in enumerate(shifts)}
    cost = float(sum(workers[w].hourly_cents * (shifts[s].end - shifts[s].start) / 60
                     for w in range(W) for s in range(S) if x[y(w, s)]))
    changes = None
    if previous:
        changes = sum(len(set(assignments[s]) ^ previous.get(s, set())) for s in shift_refs)
    uncovered = {shift.ref: int(x[W * S + s]) if soft else 0 for s, shift in enumerate(shifts)}
    return RosterPlan(status, assignments, cost, changes, uncovered)


# --------------------------------------------------------------------------- ingredients


@dataclass(frozen=True)
class IngredientOrderPlan:
    status: str
    packs: list[int] | None
    cost_cents: float | None
    expected_short_units: float | None
    stockout_scenarios: float | None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_ingredient_order(
    usage_scenarios: Sequence[Sequence[float]],
    *,
    on_hand: float,
    pack_size: float,
    pack_cost_cents: int,
    order_fee_cents: int,
    delivery_days: Sequence[int],
    storage_capacity: float,
    shortage_cents_per_unit: int,
    holding_cents_per_unit_day: float = 0.0,
    max_packs_per_delivery: int = 100,
    time_limit_seconds: float = 30.0,
) -> IngredientOrderPlan:
    """Choose whole packs per delivery day across uncertain daily usage.

    ``usage_scenarios[k][t]`` is usage on day t in scenario k (e.g. flour
    grams implied by learned demand). Packs n_t are integers, only on
    ``delivery_days``; binary o_t pays ``order_fee_cents`` when n_t > 0.
    Per scenario: inventory I_tk = I_(t-1)k + pack_size n_t - use_tk + short_tk,
    I >= 0, short >= 0, and stock after a delivery must fit in storage.
    Objective: packs + fees + average(shortage + holding cost). One order plan
    must serve every scenario (here-and-now decision, recourse is shortage).
    """
    np, *_ = _require_scipy()
    if not usage_scenarios:
        raise ValueError("provide usage scenarios")
    T = len(usage_scenarios[0])
    K = len(usage_scenarios)
    if T == 0 or T > 60 or K > MAX_SCENARIOS or any(len(u) != T for u in usage_scenarios):
        raise ValueError("scenarios must share a 1-60 day horizon")
    use = np.array([[_finite(v, "usage", minimum=0) for v in u] for u in usage_scenarios])
    on_hand = _finite(on_hand, "on_hand", minimum=0)
    pack_size = _finite(pack_size, "pack_size", minimum=1e-9)
    storage = _finite(storage_capacity, "storage_capacity", minimum=0)
    for name, v in (("pack_cost_cents", pack_cost_cents), ("order_fee_cents", order_fee_cents),
                    ("shortage_cents_per_unit", shortage_cents_per_unit),
                    ("max_packs_per_delivery", max_packs_per_delivery)):
        _whole(v, name)
    holding = _finite(holding_cents_per_unit_day, "holding_cents_per_unit_day", minimum=0)
    days = sorted(set(delivery_days))
    if any(type(d) is not int or not 0 <= d < T for d in days):
        raise ValueError("delivery days must be integers inside the horizon")
    if on_hand > storage:
        raise ValueError("on_hand already exceeds storage")
    D = len(days)
    # variables: n_d (D), o_d (D), I_tk (T*K), short_tk (T*K)
    nidx = lambda d: d  # noqa: E731
    oidx = lambda d: D + d  # noqa: E731
    iidx = lambda t, k: 2 * D + t * K + k  # noqa: E731
    uidx = lambda t, k: 2 * D + T * K + t * K + k  # noqa: E731
    n = 2 * D + 2 * T * K
    c = np.zeros(n)
    lower, upper = np.zeros(n), np.full(n, np.inf)
    integrality = np.zeros(n, dtype=int)
    for d in range(D):
        c[nidx(d)], c[oidx(d)] = pack_cost_cents, order_fee_cents
        upper[nidx(d)], upper[oidx(d)] = max_packs_per_delivery, 1
        integrality[nidx(d)] = integrality[oidx(d)] = 1
    for t in range(T):
        for k in range(K):
            c[iidx(t, k)] = holding / K
            c[uidx(t, k)] = shortage_cents_per_unit / K
    arrive = {day: d for d, day in enumerate(days)}
    constraints = []
    rows, lbs = [], []
    store_rows, store_ub = [], []
    for k in range(K):
        for t in range(T):
            # I_tk - I_(t-1)k - pack n_t - short_tk = -use_tk  (I_-1 = on_hand)
            row = np.zeros(n)
            row[iidx(t, k)] = 1
            row[uidx(t, k)] = -1
            rhs = -use[k, t]
            if t:
                row[iidx(t - 1, k)] = -1
            else:
                rhs += on_hand
            if t in arrive:
                row[nidx(arrive[t])] = -pack_size
                srow = np.zeros(n)
                srow[nidx(arrive[t])] = pack_size
                cap = storage - (0 if t else on_hand)
                if t:
                    srow[iidx(t - 1, k)] = 1
                store_rows.append(srow)
                store_ub.append(cap)
            rows.append(row)
            lbs.append(rhs)
    constraints.append((np.array(rows), np.array(lbs), np.array(lbs)))
    if store_rows:
        constraints.append((np.array(store_rows), -np.inf, np.array(store_ub)))
    link = np.zeros((D, n))
    for d in range(D):
        link[d, nidx(d)], link[d, oidx(d)] = 1, -max_packs_per_delivery
    if D:
        constraints.append((link, -np.inf, 0))
    result = _solve(c, constraints, integrality, lower, upper, time_limit_seconds)
    status, usable = _status(result)
    if not usable:
        return IngredientOrderPlan(status, None, None, None, None)
    x = result.x
    packs = [0] * T
    for day, d in arrive.items():
        packs[day] = int(round(x[nidx(d)]))
    shorts = np.array([[x[uidx(t, k)] for t in range(T)] for k in range(K)])
    return IngredientOrderPlan(
        status, packs, float(result.fun), float(shorts.sum(axis=1).mean()),
        float((shorts.sum(axis=1) > 1e-6).mean()),
    )


# --------------------------------------------------------------------------- deliveries


@dataclass(frozen=True)
class DeliverySlot:
    ref: str
    capacity_minutes: float

    def __post_init__(self):
        if not self.ref:
            raise ValueError("slot ref required")
        _finite(self.capacity_minutes, "capacity_minutes", minimum=0)


@dataclass(frozen=True)
class DeliveryOrder:
    """An order that may go in any slot in ``preferences`` (slot -> cost cents).

    ``minutes`` should be a conservative learned duration, e.g. the
    :func:`duration_upper_bound` of past drops in the same zone.
    """

    ref: str
    minutes: float
    preferences: Mapping[str, int]
    decline_cents: int

    def __post_init__(self):
        if not self.ref or not self.preferences:
            raise ValueError("orders need a ref and at least one acceptable slot")
        _finite(self.minutes, "minutes", minimum=0)
        _whole(self.decline_cents, "decline_cents")
        object.__setattr__(self, "preferences", dict(self.preferences))
        for v in self.preferences.values():
            _whole(v, "preference cost")


@dataclass(frozen=True)
class DeliveryPlan:
    status: str
    slots: dict[str, list[str]] | None
    declined: list[str] | None
    cost_cents: float | None
    minutes: dict[str, float] | None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_delivery_slots(
    orders: Sequence[DeliveryOrder],
    slots: Sequence[DeliverySlot],
    *,
    time_limit_seconds: float = 30.0,
) -> DeliveryPlan:
    """Assign each order to one acceptable slot or decline it, at least cost.

    Binary y_os for acceptable pairs and r_o for declining. Each order: sum_s
    y_os + r_o = 1. Each slot: sum_o minutes_o y_os <= capacity_s. Objective:
    preference costs plus decline costs. A decline is a recommendation to call
    the customer, never a cancellation.
    """
    np, *_ = _require_scipy()
    if not orders or not slots:
        raise ValueError("provide orders and slots")
    slot_refs = [s.ref for s in slots]
    if len(set(slot_refs)) != len(slots) or len({o.ref for o in orders}) != len(orders):
        raise ValueError("order and slot refs must be unique")
    if len(orders) * len(slots) > 20000:
        raise ValueError("delivery size budget exceeded")
    pairs = [(o, s) for o, order in enumerate(orders) for s, ref in enumerate(slot_refs)
             if ref in order.preferences]
    if any(set(order.preferences) - set(slot_refs) for order in orders):
        raise ValueError("preference names an unknown slot")
    O = len(orders)
    n = len(pairs) + O
    c = np.zeros(n)
    for j, (o, s) in enumerate(pairs):
        c[j] = orders[o].preferences[slot_refs[s]]
    for o, order in enumerate(orders):
        c[len(pairs) + o] = order.decline_cents
    one = np.zeros((O, n))
    cap = np.zeros((len(slots), n))
    for j, (o, s) in enumerate(pairs):
        one[o, j] = 1
        cap[s, j] = orders[o].minutes
    for o in range(O):
        one[o, len(pairs) + o] = 1
    constraints = [(one, 1, 1), (cap, -np.inf, np.array([s.capacity_minutes for s in slots], float))]
    result = _solve(c, constraints, np.ones(n, dtype=int), np.zeros(n), np.ones(n), time_limit_seconds)
    status, usable = _status(result)
    if not usable:
        return DeliveryPlan(status, None, None, None, None)
    x = np.round(result.x).astype(int)
    assigned = {ref: [] for ref in slot_refs}
    minutes = {ref: 0.0 for ref in slot_refs}
    for j, (o, s) in enumerate(pairs):
        if x[j]:
            assigned[slot_refs[s]].append(orders[o].ref)
            minutes[slot_refs[s]] += orders[o].minutes
    declined = [orders[o].ref for o in range(O) if x[len(pairs) + o]]
    return DeliveryPlan(status, assigned, declined, float(result.fun), minutes)
