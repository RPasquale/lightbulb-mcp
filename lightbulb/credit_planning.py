"""Credit Golden Loop: learned default risk and limit-dependent orders feeding one exact credit-limit plan.

The loop for a business that sells on trade terms (a coffee roaster selling to
cafes, a wholesaler, a trade supplier, an agency billing monthly):

1. learn each customer's chance of paying very late or not at all this quarter
   with a binary :mod:`lightbulb.learning` task, and how much it orders at each
   credit limit with a count task (customers on prepay order less);
   :func:`default_scenarios` turns the default probabilities into equally likely
   quarters, each scaled by one past quarter's observed / predicted default
   rate (a bad season hits many customers at once);
2. :func:`plan_credit_limits` chooses one limit per customer from a short
   ladder (prepay, $500, ...) to maximise expected margin on the orders each
   limit allows, minus expected write-offs and the cost of carrying the
   receivables, so that the limits fit inside the business's own credit
   headroom, no customer holds more than a set share of all credit, limits go
   up at most one step a quarter, and quarterly write-offs stay under the
   owner's limit in a chosen share of scenarios (a chance constraint);
3. a person approves the limits; nothing here changes one.
   :func:`simulate_credit` scores any set of limits against what actually
   happened, and :func:`paid_trades_rule` is the incumbent rule (a small limit
   for new customers, a larger one after so many paid orders).

How it differs from ``company_exchange_credit`` (a fixed owner policy by paid
trades) and ``cash_planning`` (0.29.0, when customers pay and when to pay
bills): nothing there learns who defaults, prices how a limit changes orders,
or chooses limits for the whole book under a credit line and a loss target.
Neither is changed.

Money is in integer cents. Exposure on default is what a customer owes when it
stops paying: the larger of its open balance and min(limit, orders over its
payment terms). The solver is SciPy's ``milp`` (HiGHS), installed by
``lightbulb-sdk[workflow-learning]``. Every plan carries the solver status and
``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

__all__ = [
    "CreditPlan",
    "TradeCustomer",
    "default_scenarios",
    "paid_trades_rule",
    "plan_credit_limits",
    "simulate_credit",
]

MAX_CUSTOMERS = 2000
MAX_LEVELS = 12
MAX_SCENARIOS = 1000
MAX_VARIABLES = 200_000
QUARTER_DAYS = 91
APPROVAL_NOTE = "Proposal for human approval; it does not change any customer's credit limit."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use credit planning.") from exc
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
class TradeCustomer:
    """One customer on trade terms.

    ``orders_cents_by_limit[L]`` is the order value expected over the quarter
    if its limit is L cents (0 = prepay only); ``margin_rate`` is the gross
    margin on those orders. ``open_balance_cents`` is owed today and is lost if
    the customer stops paying, whatever the new limit. ``terms_days`` is how
    long it has to pay, so its balance runs at about its orders over that many
    days, capped by its limit.
    """

    ref: str
    current_limit_cents: int
    margin_rate: float
    orders_cents_by_limit: Mapping[int, int]
    open_balance_cents: int = 0
    terms_days: int = 30

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("customer ref required")
        _whole(self.current_limit_cents, "current_limit_cents")
        _finite(self.margin_rate, "margin_rate", minimum=0, maximum=1)
        orders = {}
        for limit, value in dict(self.orders_cents_by_limit).items():
            orders[_whole(limit, "limit level")] = _whole(value, f"{self.ref} orders at {limit}")
        if not orders:
            raise ValueError(f"{self.ref}: orders_cents_by_limit needs at least one level")
        object.__setattr__(self, "orders_cents_by_limit", dict(sorted(orders.items())))
        _whole(self.open_balance_cents, "open_balance_cents")
        _whole(self.terms_days, "terms_days", minimum=1)
        if self.terms_days > QUARTER_DAYS:
            raise ValueError("terms_days is limited to one quarter")


def _exposure(customer: TradeCustomer, limit_cents: int, orders_cents: float) -> float:
    """What the customer owes when it stops paying: max(open balance, min(limit, orders x terms / 91))."""
    return max(float(customer.open_balance_cents),
               min(float(limit_cents), float(orders_cents) * customer.terms_days / QUARTER_DAYS))


def _check(customers, levels=None):
    if not customers or len(customers) > MAX_CUSTOMERS:
        raise ValueError(f"provide between 1 and {MAX_CUSTOMERS} customers")
    if any(not isinstance(c, TradeCustomer) for c in customers):
        raise ValueError("customers must be TradeCustomer objects")
    if len({c.ref for c in customers}) != len(customers):
        raise ValueError("duplicate customer ref")
    if levels is not None:
        for c in customers:
            missing = [l for l in levels if l not in c.orders_cents_by_limit]
            if missing:
                raise ValueError(f"{c.ref}: orders_cents_by_limit has no value for level(s) {missing}")


def default_scenarios(
    default_probability: Mapping[str, float],
    quarter_shocks: Sequence[float],
    *,
    scenarios: int = 200,
    seed: int = 0,
) -> list[dict[str, bool]]:
    """Equally likely quarters: which customers stop paying.

    Scenario k picks one past quarter's shock s (observed / predicted default
    rate on a quarter the model never trained on; an empty list means s = 1),
    then customer c defaults when u_ck < min(1, p_c s), with one uniform number
    per customer and scenario. A bad quarter is bad for many customers at once.
    Deterministic for a given seed.
    """
    import numpy as np

    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS:
        raise ValueError(f"scenarios is limited to {MAX_SCENARIOS}")
    if not default_probability:
        raise ValueError("provide default probabilities")
    refs = list(default_probability)
    p = np.array([_finite(default_probability[r], f"default_probability[{r}]", minimum=0, maximum=1) for r in refs])
    shocks = [_finite(s, "quarter shock", minimum=0) for s in quarter_shocks] or [1.0]
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        s = shocks[int(rng.integers(len(shocks)))]
        u = rng.random(len(refs))
        out.append({r: bool(u[j] < min(1.0, p[j] * s)) for j, r in enumerate(refs)})
    return out


def paid_trades_rule(
    customers: Sequence[TradeCustomer],
    *,
    paid_trades: Mapping[str, int],
    new_limit_cents: int = 50000,
    paid_limit_cents: int = 250000,
    trades_needed: int = 3,
) -> dict[str, int]:
    """The incumbent rule: ``new_limit_cents`` until a customer has paid
    ``trades_needed`` orders, then ``paid_limit_cents``. Nothing is learned."""
    _check(customers)
    _whole(new_limit_cents, "new_limit_cents")
    _whole(paid_limit_cents, "paid_limit_cents")
    _whole(trades_needed, "trades_needed")
    out = {}
    for c in customers:
        n = _whole(paid_trades.get(c.ref, 0), f"paid_trades[{c.ref}]")
        out[c.ref] = paid_limit_cents if n >= trades_needed else new_limit_cents
    return out


def simulate_credit(
    customers: Sequence[TradeCustomer],
    limits: Mapping[str, int],
    defaulted: Mapping[str, bool],
    orders: Mapping[str, float],
    *,
    carry_rate: float = 0.0,
) -> dict:
    """Score limits against one quarter that happened.

    ``orders[ref]`` is the order value the customer actually placed under its
    limit, ``defaulted[ref]`` whether it stopped paying. Per customer:

        margin = margin_rate x orders
        write_off = exposure (max(open balance, min(limit, orders x terms / 91))) if defaulted else 0
        carry = carry_rate x min(limit, orders x terms / 91)
        profit = margin - write_off - carry

    the quantity :func:`plan_credit_limits` maximises in expectation.
    """
    _check(customers)
    rate = _finite(carry_rate, "carry_rate", minimum=0, maximum=1)
    margin, write_off, carry, profit = {}, {}, {}, {}
    for c in customers:
        limit = _whole(limits[c.ref], f"limits[{c.ref}]")
        o = _finite(orders[c.ref], f"orders[{c.ref}]", minimum=0)
        if type(defaulted[c.ref]) is not bool:
            raise ValueError("defaulted values must be True or False")
        margin[c.ref] = c.margin_rate * o
        write_off[c.ref] = _exposure(c, limit, o) if defaulted[c.ref] else 0.0
        carry[c.ref] = rate * min(float(limit), o * c.terms_days / QUARTER_DAYS)
        profit[c.ref] = margin[c.ref] - write_off[c.ref] - carry[c.ref]
    return {"margin_cents": sum(margin.values()), "write_off_cents": sum(write_off.values()),
            "carry_cents": sum(carry.values()), "profit_cents": sum(profit.values()),
            "credit_extended_cents": sum(int(limits[c.ref]) for c in customers),
            "defaults": sum(bool(defaulted[c.ref]) for c in customers),
            "by_customer": {c.ref: {"margin_cents": margin[c.ref], "write_off_cents": write_off[c.ref],
                                    "carry_cents": carry[c.ref], "profit_cents": profit[c.ref]} for c in customers}}


@dataclass(frozen=True)
class CreditPlan:
    status: str
    limits: dict[str, int] | None
    expected_margin_cents: float | None
    expected_write_off_cents: float | None
    loss_limit_probability: float | None
    exposure_cents: int | None
    expected_profit_cents: float | None = None
    scenarios: int = 0
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def _allowed(c: TradeCustomer, levels: Sequence[int]) -> list[int]:
    """Levels the customer may get this quarter: any level down, at most one step up."""
    above = [l for l in levels if l > c.current_limit_cents]
    cap = above[0] if above else levels[-1]
    return [l for l in levels if l <= max(cap, c.current_limit_cents)]


def plan_credit_limits(
    customers: Sequence[TradeCustomer],
    levels_cents: Sequence[int],
    defaults: Sequence[Mapping[str, bool]],
    *,
    credit_headroom_cents: int,
    max_write_off_cents: int,
    loss_probability: float = 0.05,
    max_share: float = 0.15,
    carry_rate: float = 0.0,
    time_limit_seconds: float = 60.0,
) -> CreditPlan:
    """Choose one credit limit per customer from the ladder, maximising expected profit over scenarios.

    Decision: y_cl = 1 if customer c gets limit level L_l (exactly one per
    customer; levels more than one step above its current limit are not
    allowed this quarter). With expected orders O_cl at that limit, margin
    rate m_c, exposure E_cl = max(open balance, min(L_l, O_cl terms_c / 91))
    and D_ck = 1 when customer c defaults in scenario k:

        max sum_cl y_cl [m_c O_cl - carry_rate min(L_l, O_cl terms_c / 91)] - (1/K) sum_k sum_cl D_ck E_cl y_cl

    subject to
        sum_l y_cl = 1                                  one limit per customer
        sum_cl L_l y_cl <= credit_headroom_cents        the limits fit inside the business's own credit line
        sum_l L_l y_cl <= max_share sum_c'l L_l y_c'l   no customer above max_share of all credit
        sum_cl D_ck E_cl y_cl <= W + M_k v_k            write-offs over W only where v_k = 1
        sum_k v_k <= floor(loss_probability K)          ... in at most that share of scenarios
        y, v binary

    INFEASIBLE when no ladder choice meets them (for example the open balances
    alone already break the loss limit too often). Solved exactly (to HiGHS's
    default MIP gap). The plan is a proposal for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    levels = sorted({_whole(l, "level") for l in levels_cents})
    if not levels or len(levels) > MAX_LEVELS:
        raise ValueError(f"provide between 1 and {MAX_LEVELS} limit levels")
    _check(customers, levels)
    _whole(credit_headroom_cents, "credit_headroom_cents")
    _whole(max_write_off_cents, "max_write_off_cents")
    alpha = _finite(loss_probability, "loss_probability", minimum=0, maximum=1)
    share = _finite(max_share, "max_share", minimum=0, maximum=1)
    rate = _finite(carry_rate, "carry_rate", minimum=0, maximum=1)
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)
    if not defaults or len(defaults) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} default scenarios")
    refs = [c.ref for c in customers]
    for sc in defaults:
        if set(sc) != set(refs) or any(type(v) is not bool for v in sc.values()):
            raise ValueError("each default scenario must give True/False for every customer, and only the customers")
    C, L, K = len(customers), len(levels), len(defaults)
    nv = C * L + K
    if nv > MAX_VARIABLES or C * L * K > 20 * MAX_VARIABLES:
        raise ValueError("plan too large; use fewer scenarios or customers")
    D = np.array([[1.0 if sc[r] else 0.0 for r in refs] for sc in defaults])  # K x C
    Y = lambda c, l: c * L + l  # noqa: E731
    v0 = C * L

    O = np.array([[float(c.orders_cents_by_limit[l]) for l in levels] for c in customers])
    E = np.array([[_exposure(c, l, O[i, j]) for j, l in enumerate(levels)] for i, c in enumerate(customers)])
    carried = np.array([[min(float(l), O[i, j] * c.terms_days / QUARTER_DAYS) for j, l in enumerate(levels)]
                        for i, c in enumerate(customers)])
    pdef = D.mean(axis=0)  # share of scenarios in which each customer defaults
    obj = np.zeros(nv)
    upper = np.ones(nv)
    for i, c in enumerate(customers):
        ok = set(_allowed(c, levels))
        for j, l in enumerate(levels):
            obj[Y(i, j)] = -(c.margin_rate * O[i, j] - rate * carried[i, j] - pdef[i] * E[i, j])
            if l not in ok:
                upper[Y(i, j)] = 0.0

    rows, cols, vals, lb, ub = [], [], [], [], []

    def row(entries, low, high):
        r = len(lb)
        for col, val in entries:
            rows.append(r)
            cols.append(col)
            vals.append(val)
        lb.append(low)
        ub.append(high)

    for i in range(C):  # one limit per customer
        row([(Y(i, j), 1.0) for j in range(L)], 1.0, 1.0)
    row([(Y(i, j), float(l)) for i in range(C) for j, l in enumerate(levels) if l], -np.inf, float(credit_headroom_cents))
    if share < 1.0:  # concentration
        for i in range(C):
            entries = {}
            for ii in range(C):
                for j, l in enumerate(levels):
                    if l:
                        entries[Y(ii, j)] = entries.get(Y(ii, j), 0.0) - share * l + (l if ii == i else 0.0)
            row(list(entries.items()), -np.inf, 0.0)
    W = float(max_write_off_cents)
    allowed_breaches = int(math.floor(alpha * K + 1e-9))
    worst = (D[:, :, None] * E[None, :, :]).max(axis=2).sum(axis=1)  # K: the largest possible write-off per scenario
    for k in range(K):
        big = max(0.0, float(worst[k]) - W)
        if big <= 0:
            upper[v0 + k] = 0.0
            continue
        entries = [(Y(i, j), D[k, i] * E[i, j]) for i in range(C) if D[k, i] for j in range(L)]
        row(entries + [(v0 + k, -big)], -np.inf, W)
    row([(v0 + k, 1.0) for k in range(K)], -np.inf, float(allowed_breaches))

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), nv)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=np.ones(nv, dtype=int), bounds=Bounds(np.zeros(nv), upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return CreditPlan(status, None, None, None, None, None, scenarios=K)
    x = result.x
    pick = {customers[i].ref: int(np.argmax([x[Y(i, j)] for j in range(L)])) for i in range(C)}
    limits = {r: levels[j] for r, j in pick.items()}
    margin = sum(customers[i].margin_rate * O[i, pick[r]] for i, r in enumerate(refs))
    carry = sum(rate * carried[i, pick[r]] for i, r in enumerate(refs))
    losses = D @ np.array([E[i, pick[r]] for i, r in enumerate(refs)])
    return CreditPlan(
        status, limits, expected_margin_cents=float(margin), expected_write_off_cents=float(losses.mean()),
        loss_limit_probability=float(np.mean(losses <= W + 1e-6)), exposure_cents=int(sum(limits.values())),
        expected_profit_cents=float(margin - carry - losses.mean()), scenarios=K,
        mip_gap=float(getattr(result, "mip_gap", 0.0) or 0.0),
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
