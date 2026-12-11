"""Cash Runway Golden Loop: learned payment timing feeding an exact payment plan.

The loop for a small firm whose customers pay late and whose bills do not wait
(an accounting practice, an agency, a trades business):

1. learn how many days each customer invoice takes to be paid with
   :mod:`lightbulb.learning` (or any forecaster), and keep the errors it made
   on invoices it never trained on, grouped by the period they belong to;
2. :func:`receipt_scenarios` turns today's open invoices, their predicted pay
   days and those out-of-sample errors into equally likely daily cash-in
   paths; each scenario replays one past period's errors, so a slow month
   stays slow for every customer at once;
3. :func:`plan_payments` chooses the day to pay every bill (early for a
   discount, on time, or late for a fee) that minimises the expected cost of
   paying them, including interest on the credit line and a penalty for every
   dollar-day below the cash floor, with an optional hard limit on the share
   of scenarios that may breach the floor at all;
4. a person approves the plan; nothing here pays, transfers or borrows.
   :func:`simulate_cash` scores any payment schedule against the cash that
   actually arrived, so the loop can be compared with the incumbent rule
   (:func:`due_date_rule`: pay everything on its due date) on held-out periods.

Money is in integer cents and time in whole days from today (day 0). The
solver is SciPy's ``milp`` (HiGHS), installed by ``lightbulb-sdk[workflow-learning]``.
Every plan carries the solver status and ``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

__all__ = [
    "Bill",
    "PaymentPlan",
    "Receivable",
    "due_date_rule",
    "plan_payments",
    "receipt_scenarios",
    "simulate_cash",
]

MAX_BILLS = 200
MAX_DAYS = 366
MAX_SCENARIOS = 500
MAX_VARIABLES = 400_000
APPROVAL_NOTE = "Proposal for human approval; it does not pay, transfer or borrow."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use cash planning.") from exc
    return np, Bounds, LinearConstraint, milp, coo_matrix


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


def _horizon(horizon):
    _whole(horizon, "horizon", minimum=1)
    if horizon > MAX_DAYS:
        raise ValueError(f"horizon is limited to {MAX_DAYS} days")
    return horizon


def _daily(values, horizon, name):
    if values is None:
        return [0] * horizon
    values = list(values)
    if len(values) != horizon:
        raise ValueError(f"{name} must give one amount per day of the horizon")
    return [_whole(v, f"{name}[{t}]") for t, v in enumerate(values)]


# --------------------------------------------------------------------------- bills


@dataclass(frozen=True)
class Bill:
    """One supplier bill that must be paid within the horizon.

    ``available_day`` is the first day it can be paid (the day it arrives).
    Paying on or before ``discount_until`` saves ``discount_cents`` (an early
    payment discount such as 2/10 net 30). Paying after ``due_day`` costs
    ``late_fee_cents`` once plus ``daily_late_fee_cents`` for every day late.
    """

    ref: str
    amount_cents: int
    due_day: int
    available_day: int = 0
    discount_cents: int = 0
    discount_until: int | None = None
    late_fee_cents: int = 0
    daily_late_fee_cents: int = 0

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("bill ref required")
        _whole(self.amount_cents, "amount_cents", minimum=1)
        for name in ("due_day", "available_day", "discount_cents", "late_fee_cents", "daily_late_fee_cents"):
            _whole(getattr(self, name), name)
        if self.discount_cents > self.amount_cents:
            raise ValueError("discount cannot exceed the bill")
        if (self.discount_until is None) != (self.discount_cents == 0):
            raise ValueError("give discount_until exactly when there is a discount")
        if self.discount_until is not None:
            _whole(self.discount_until, "discount_until")
            if self.discount_until < self.available_day:
                raise ValueError("discount window closes before the bill arrives")

    def cost_if_paid(self, day: int) -> int:
        """Cash that leaves the bank if the bill is paid on ``day``."""
        _whole(day, "day")
        if day < self.available_day:
            raise ValueError(f"{self.ref} cannot be paid before day {self.available_day}")
        cost = self.amount_cents
        if self.discount_until is not None and day <= self.discount_until:
            cost -= self.discount_cents
        if day > self.due_day:
            cost += self.late_fee_cents + self.daily_late_fee_cents * (day - self.due_day)
        return cost


def _check_bills(bills, horizon):
    if not bills:
        raise ValueError("provide at least one bill")
    if len(bills) > MAX_BILLS:
        raise ValueError("bill budget exceeded")
    refs = [b.ref for b in bills]
    if len(set(refs)) != len(refs):
        raise ValueError("duplicate bill ref")
    for b in bills:
        if not isinstance(b, Bill):
            raise ValueError("bills must be Bill objects")
        if b.available_day >= horizon:
            raise ValueError(f"{b.ref} arrives after the horizon")


def due_date_rule(bills: Sequence[Bill], horizon: int) -> dict[str, int]:
    """The incumbent rule: pay every bill on its due date (or the last day of
    the horizon, if it is due later), never early for a discount."""
    _horizon(horizon)
    _check_bills(bills, horizon)
    return {b.ref: max(b.available_day, min(b.due_day, horizon - 1)) for b in bills}


# --------------------------------------------------------------------------- receipts


@dataclass(frozen=True)
class Receivable:
    """One open customer invoice: ``expected_day`` is the predicted pay day
    (days from today, fractional allowed); it cannot arrive before ``earliest_day``."""

    ref: str
    amount_cents: int
    expected_day: float
    earliest_day: int = 0

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("receivable ref required")
        _whole(self.amount_cents, "amount_cents", minimum=1)
        _finite(self.expected_day, "expected_day")
        _whole(self.earliest_day, "earliest_day")


def receipt_scenarios(
    receivables: Sequence[Receivable],
    errors: Sequence[Sequence[float]],
    *,
    horizon: int,
    scenarios: int = 50,
    seed: int = 0,
) -> list[list[int]]:
    """Equally likely daily cash-in paths (cents per day) for the open invoices.

    ``errors`` holds out-of-sample pay-day errors (actual minus predicted days)
    grouped by the past period they come from, e.g. one list per month the
    forecaster never trained on. Scenario k picks one period at random, then
    gives every invoice an error drawn from that period's list, so customers
    that were slow together stay slow together. An invoice lands on
    round(expected_day + error), never before ``earliest_day``; cash that lands
    on or after ``horizon`` is outside the plan. This is an empirical
    (residual-resampling) model: it assumes those past periods are
    exchangeable with the one being planned. Deterministic for a given seed.
    """
    import numpy as np

    _horizon(horizon)
    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS:
        raise ValueError("scenario budget exceeded")
    if not receivables:
        raise ValueError("provide at least one receivable")
    refs = [r.ref for r in receivables]
    if len(set(refs)) != len(refs):
        raise ValueError("duplicate receivable ref")
    groups = []
    for g in errors:
        values = [_finite(e, "error") for e in g]
        if not values:
            raise ValueError("each error period needs at least one error")
        groups.append(np.array(values))
    if not groups:
        raise ValueError("provide at least one period of out-of-sample errors")
    rng = np.random.default_rng(seed)
    paths = []
    for _ in range(scenarios):
        pool = groups[int(rng.integers(len(groups)))]
        draws = pool[rng.integers(len(pool), size=len(receivables))]
        path = [0] * horizon
        for r, e in zip(receivables, draws):
            day = max(r.earliest_day, int(round(r.expected_day + float(e))))
            if day < horizon:
                path[day] += r.amount_cents
        paths.append(path)
    return paths


# --------------------------------------------------------------------------- plan


@dataclass(frozen=True)
class PaymentPlan:
    status: str
    pay_day: dict[str, int] | None
    paid_cents: dict[str, int] | None
    expected_cost_cents: float | None
    discounts_cents: int | None
    late_fees_cents: int | None
    expected_interest_cents: float | None
    expected_shortfall_cent_days: float | None
    breach_share: float | None
    credit_share: float | None
    expected_cash_cents: list[float] | None
    low_cash_cents: list[float] | None
    scenarios: int
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def simulate_cash(
    bills: Sequence[Bill],
    pay_day: Mapping[str, int],
    *,
    horizon: int,
    opening_cents: int,
    inflows: Sequence[int],
    fixed_outflows: Sequence[int] | None = None,
    floor_cents: int = 0,
    credit_limit_cents: int = 0,
    daily_interest: float = 0.0,
    shortfall_penalty: float = 1.0,
) -> dict:
    """Score a payment schedule against one cash-in path, day by day.

    Cash (before credit) on day t is the opening balance plus everything that
    came in, minus fixed outflows (payroll, rent) and bills paid, up to day t.
    The credit line covers the gap to the floor, c_t = clip(floor - cash_t, 0,
    limit), at ``daily_interest`` per cent per day; anything still below the
    floor is a shortfall (a breach). ``objective_cents`` is the quantity
    :func:`plan_payments` minimises in expectation:

        late fees - discounts + interest + shortfall_penalty * shortfall cent-days
    """
    _horizon(horizon)
    _check_bills(bills, horizon)
    _whole(opening_cents, "opening_cents", minimum=-(10**15))
    inflows = _daily(inflows, horizon, "inflows")
    fixed = _daily(fixed_outflows, horizon, "fixed_outflows")
    _whole(floor_cents, "floor_cents")
    _whole(credit_limit_cents, "credit_limit_cents")
    rate = _finite(daily_interest, "daily_interest", minimum=0)
    penalty = _finite(shortfall_penalty, "shortfall_penalty", minimum=0)
    paid_on = [0] * horizon
    discounts = late = 0
    for b in bills:
        day = pay_day.get(b.ref)
        if type(day) is not int or not b.available_day <= day < horizon:
            raise ValueError(f"{b.ref} needs a pay day in [{b.available_day}, {horizon - 1}]")
        cost = b.cost_if_paid(day)
        paid_on[day] += cost
        if cost < b.amount_cents:
            discounts += b.amount_cents - cost
        else:
            late += cost - b.amount_cents
    cash, balances = opening_cents, []
    interest = shortfall = 0.0
    breach_days = credit_days = 0
    peak_credit = 0
    for t in range(horizon):
        cash += inflows[t] - fixed[t] - paid_on[t]
        balances.append(cash)
        gap = max(0, floor_cents - cash)
        credit = min(credit_limit_cents, gap)
        short = gap - credit
        interest += rate * credit
        shortfall += short
        credit_days += credit > 0
        breach_days += short > 0
        peak_credit = max(peak_credit, credit)
    return {"discounts_cents": discounts, "late_fees_cents": late, "interest_cents": interest,
            "shortfall_cent_days": shortfall, "breach_days": breach_days, "credit_days": credit_days,
            "peak_credit_cents": peak_credit, "min_cash_cents": min(balances), "closing_cents": balances[-1],
            "cash_cents": balances, "cost_cents": late - discounts + interest,
            "objective_cents": late - discounts + interest + penalty * shortfall}


def plan_payments(
    bills: Sequence[Bill],
    *,
    horizon: int,
    opening_cents: int,
    inflow_scenarios: Sequence[Sequence[int]],
    fixed_outflows: Sequence[int] | None = None,
    floor_cents: int = 0,
    credit_limit_cents: int = 0,
    daily_interest: float = 0.0,
    shortfall_penalty: float = 1.0,
    max_breach_share: float | None = None,
    time_limit_seconds: float = 60.0,
) -> PaymentPlan:
    """Choose a pay day for every bill, minimising expected cost over scenarios.

    Decision: x_bt = 1 if bill b is paid on day t (t from its available day to
    the end of the horizon), sum_t x_bt = 1. Paying on day t costs p_bt (face
    value, minus the discount inside its window, plus late fees after the due
    day). For each scenario k and day t, with R_kt the cash in, F_t the fixed
    outflows and O the opening balance:

        sum_{tau<=t} sum_b p_b,tau x_b,tau - c_kt - u_kt <= O + sum_{tau<=t} (R_k,tau - F_tau) - floor

    c_kt in [0, credit limit] is credit drawn to hold the floor and u_kt >= 0
    is the shortfall below it. Objective (cents):

        min  sum_bt (p_bt - amount_b) x_bt + (1/K) sum_kt (interest * c_kt + penalty * u_kt)

    With ``max_breach_share`` a binary w_k marks scenarios allowed to breach
    (u_kt <= M_kt w_k) and sum_k w_k <= floor(max_breach_share * K): a hard
    chance constraint on missing the floor. A two-stage stochastic MILP solved
    exactly (to HiGHS's default MIP gap). The plan is a proposal for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    H = _horizon(horizon)
    _check_bills(bills, H)
    _whole(opening_cents, "opening_cents", minimum=-(10**15))
    _whole(floor_cents, "floor_cents")
    _whole(credit_limit_cents, "credit_limit_cents")
    rate = _finite(daily_interest, "daily_interest", minimum=0)
    penalty = _finite(shortfall_penalty, "shortfall_penalty", minimum=0)
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)
    if max_breach_share is not None and not 0 <= _finite(max_breach_share, "max_breach_share") < 1:
        raise ValueError("max_breach_share must be in [0, 1)")
    if not inflow_scenarios or len(inflow_scenarios) > MAX_SCENARIOS:
        raise ValueError("provide between 1 and 500 inflow scenarios")
    inflow = np.array([_daily(s, H, "inflow scenario") for s in inflow_scenarios], float)
    fixed = np.array(_daily(fixed_outflows, H, "fixed_outflows"), float)
    K, B = inflow.shape[0], len(bills)

    # variable layout: [x_bt for each bill and allowed day] [y_t] [c_kt] [u_kt] [w_k]
    xs = [(i, t) for i, b in enumerate(bills) for t in range(b.available_day, H)]
    nx = len(xs)
    y0 = nx
    c0 = y0 + H
    u0 = c0 + K * H
    w0 = u0 + K * H
    nw = K if max_breach_share is not None else 0
    n = w0 + nw
    if n > MAX_VARIABLES:
        raise ValueError("plan too large; shorten the horizon or use fewer scenarios")
    cost = np.array([bills[i].cost_if_paid(t) for i, t in xs], float)

    obj = np.zeros(n)
    obj[:nx] = cost - np.array([bills[i].amount_cents for i, _ in xs], float)
    obj[c0:u0] = rate / K
    obj[u0:w0] = penalty / K
    lower = np.zeros(n)
    upper = np.full(n, np.inf)
    upper[:nx] = 1
    lower[y0:c0] = -np.inf
    upper[c0:u0] = credit_limit_cents
    upper[w0:] = 1
    integrality = np.zeros(n, dtype=int)
    integrality[:nx] = 1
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

    for i in range(B):  # every bill paid exactly once
        row([(j, 1.0) for j, (b, _) in enumerate(xs) if b == i], 1.0, 1.0)
    by_day = [[] for _ in range(H)]
    for j, (_, t) in enumerate(xs):
        by_day[t].append(j)
    for t in range(H):  # y_t = y_{t-1} + sum_b p_bt x_bt (cumulative bill payments)
        entries = [(y0 + t, 1.0)] + [(j, -cost[j]) for j in by_day[t]]
        if t:
            entries.append((y0 + t - 1, -1.0))
        row(entries, 0.0, 0.0)
    cum_net = opening_cents + np.cumsum(inflow - fixed, axis=1) - floor_cents  # K x H
    worst = float(np.sum([max(b.cost_if_paid(t) for t in range(b.available_day, H)) for b in bills]))
    for k in range(K):
        for t in range(H):
            row([(y0 + t, 1.0), (c0 + k * H + t, -1.0), (u0 + k * H + t, -1.0)], -np.inf, float(cum_net[k, t]))
    if nw:
        for k in range(K):
            for t in range(H):
                big = max(0.0, worst - float(cum_net[k, t]))
                row([(u0 + k * H + t, 1.0), (w0 + k, -big)], -np.inf, 0.0)
        row([(w0 + k, 1.0) for k in range(K)], 0.0, float(math.floor(max_breach_share * K + 1e-9)))

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), n)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return PaymentPlan(status, None, None, None, None, None, None, None, None, None, None, None, K)
    x = result.x
    pay_day = {}
    for j, (i, t) in enumerate(xs):
        if x[j] > 0.5:
            pay_day[bills[i].ref] = t
    paid = {b.ref: b.cost_if_paid(pay_day[b.ref]) for b in bills}
    outcomes = [simulate_cash(bills, pay_day, horizon=H, opening_cents=opening_cents, inflows=[int(v) for v in path],
                              fixed_outflows=[int(v) for v in fixed], floor_cents=floor_cents,
                              credit_limit_cents=credit_limit_cents, daily_interest=rate,
                              shortfall_penalty=penalty) for path in inflow]
    cash = np.array([o["cash_cents"] for o in outcomes], float)
    first = outcomes[0]
    return PaymentPlan(
        status, pay_day, paid,
        expected_cost_cents=float(np.mean([o["objective_cents"] for o in outcomes])),
        discounts_cents=first["discounts_cents"], late_fees_cents=first["late_fees_cents"],
        expected_interest_cents=float(np.mean([o["interest_cents"] for o in outcomes])),
        expected_shortfall_cent_days=float(np.mean([o["shortfall_cent_days"] for o in outcomes])),
        breach_share=float(np.mean([o["breach_days"] > 0 for o in outcomes])),
        credit_share=float(np.mean([o["credit_days"] > 0 for o in outcomes])),
        expected_cash_cents=[float(v) for v in cash.mean(axis=0)],
        low_cash_cents=[float(v) for v in np.quantile(cash, 0.1, axis=0)],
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
