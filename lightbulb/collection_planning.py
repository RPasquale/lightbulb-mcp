"""Collections Golden Loop: learned uplift per invoice feeding one exact plan for a credit controller's chasing day.

The loop for a business that invoices and has to chase late payers with a few
hours a week (a print shop, an agency, a wholesaler, a trades firm):

1. learn, for each chasing action (an email only, a phone call, a call with an
   instalment offer), the probability that an overdue invoice is paid within
   the next 14 days with one binary :mod:`lightbulb.learning` task per action,
   trained on a period when the action was assigned at random (a chasing test;
   otherwise the invoices the controller chose to call differ from the rest and
   the comparison means nothing). The difference between two actions'
   predictions for the same invoice is that invoice's **uplift**: how much the
   call changes the chance of being paid, not how likely it is to be paid. An
   invoice that will be paid anyway and one that will never be paid both have
   an uplift near zero; calls are wasted on both.
2. :func:`uplift_scenarios` turns the predicted probabilities (one or more draws
   per invoice and action, e.g. shifted by how wrong the models were in each
   past week) into equally likely outcomes with common random numbers: in each
   scenario one draw index is shared by every invoice (a bad week is bad for
   everyone) and one random number per invoice is shared by every action (so a
   more likely action never pays less often in the same scenario).
3. :func:`plan_collections` chooses exactly one action per invoice to maximise
   expected cash collected within 14 days minus the actions' costs, within the
   controller's minutes for the day, at most one call per customer, an
   optional budget for offers, and an optional chance constraint: in at least
   ``target_probability`` of the scenarios the cash collected covers
   ``cash_target_cents`` (for example the gap the cash plan says payroll needs).
4. a person approves the list; nothing here sends an email or makes a call.
   :func:`simulate_collections` scores any choice against outcomes (a scenario,
   or the known outcomes of synthetic held-out data), and
   :func:`biggest_first_rule` is the incumbent rule: call the biggest overdue
   balances first until the hours run out.

How it differs from ``collections_loop`` (a fixed reminder ladder by age),
``learning.decisions.BinaryDecisionPolicy`` (one probability per unit against
two error costs, no treatment effect and no shared capacity) and
``cash_planning`` (0.29.0: when cash arrives, and which day to pay each bill):
this module learns what an action changes and spends scarce chasing time
where it changes the answer. It does not change or wrap those modules.

Money is in integer cents and time in whole minutes. The solver is SciPy's
``milp`` (HiGHS), installed by ``lightbulb-sdk[workflow-learning]``. Every plan
carries the solver status and ``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

__all__ = [
    "ChaseAction",
    "CollectionPlan",
    "OverdueInvoice",
    "biggest_first_rule",
    "plan_collections",
    "simulate_collections",
    "uplift_scenarios",
]

MAX_INVOICES = 2_000
MAX_ACTIONS = 10
MAX_SCENARIOS = 1_000
MAX_VARIABLES = 200_000
TIE_BREAK_CENTS_PER_MINUTE = 1e-3
APPROVAL_NOTE = "Proposal for human approval; it does not send any message or make any call."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use collection planning.") from exc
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
class OverdueInvoice:
    """One overdue invoice: ``amount_cents`` still owed by ``customer``,
    ``days_overdue`` past its due date. A ``disputed`` invoice is never given
    an action that costs money (no offer on an invoice the customer disputes)."""

    ref: str
    customer: str
    amount_cents: int
    days_overdue: int
    disputed: bool = False

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("invoice ref required")
        if not isinstance(self.customer, str) or not self.customer:
            raise ValueError("customer required")
        _whole(self.amount_cents, "amount_cents", minimum=1)
        _whole(self.days_overdue, "days_overdue")
        if type(self.disputed) is not bool:
            raise ValueError("disputed must be True or False")


@dataclass(frozen=True)
class ChaseAction:
    """One way to chase an invoice: ``minutes`` of the controller's time and
    ``cost_cents`` of money (an instalment set-up fee, a waived late fee). An
    action with zero minutes (the automatic email) is the default; any action
    with minutes is a contact with the customer."""

    name: str
    minutes: int
    cost_cents: int = 0

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("action name required")
        _whole(self.minutes, "minutes")
        _whole(self.cost_cents, "cost_cents")


@dataclass(frozen=True)
class CollectionPlan:
    """The chosen action per invoice and what it is expected to bring in.

    ``expected_cash_cents`` is the mean over scenarios of the cash collected
    within the outcome window; ``default_cash_cents`` the same if every invoice
    got only the default action (their difference is the plan's expected
    uplift); ``cash_target_probability`` the share of scenarios in which the
    cash covers the target (1.0 when there is no target)."""

    status: str
    actions: dict[str, str] | None
    expected_cash_cents: float | None
    cash_target_probability: float | None
    minutes_used: int | None
    cost_cents: int | None = None
    default_cash_cents: float | None = None
    scenarios: int = 0
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def _check(invoices, actions):
    if not invoices or len(invoices) > MAX_INVOICES:
        raise ValueError(f"provide between 1 and {MAX_INVOICES} invoices")
    if len({i.ref for i in invoices}) != len(invoices):
        raise ValueError("invoice refs must be distinct")
    if not actions or len(actions) > MAX_ACTIONS:
        raise ValueError(f"provide between 1 and {MAX_ACTIONS} actions")
    if len({a.name for a in actions}) != len(actions):
        raise ValueError("action names must be distinct")
    if not any(a.minutes == 0 and a.cost_cents == 0 for a in actions):
        raise ValueError("include a default action with zero minutes and zero cost (the automatic email)")


def _allowed(invoice, action):
    return not (invoice.disputed and action.cost_cents > 0)


def uplift_scenarios(
    pay_probability: Mapping[str, Mapping[str, Sequence[float]]],
    *,
    scenarios: int = 100,
    seed: int = 0,
) -> list[dict[str, dict[str, bool]]]:
    """Equally likely paid / not-paid outcomes for every invoice under every action.

    ``pay_probability[invoice][action]`` holds one or more draws of the
    probability that the invoice is paid within the outcome window if it gets
    that action; every invoice and action must have the same number of draws
    D. Draw j of every invoice belongs together (for example the predictions
    shifted by how wrong the models were in past week j, or one bootstrap
    refit), so scenario k picks one index j for all invoices: a bad week is bad
    for everyone. Scenario k also draws one uniform u_i per invoice, shared by
    every action (common random numbers), and invoice i is paid under action a
    when u_i < p_ia(j). So in any one scenario an action with a higher
    probability never pays less often, and the difference between two actions
    is the uplift, not noise. Deterministic for a given seed.
    """
    import numpy as np

    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS:
        raise ValueError("scenario budget exceeded")
    if not pay_probability:
        raise ValueError("provide pay probabilities")
    refs = list(pay_probability)
    names = None
    draws = None
    P = {}
    for r in refs:
        row = pay_probability[r]
        if names is None:
            names = list(row)
        if not row or set(row) != set(names):
            raise ValueError("every invoice needs a probability for the same actions")
        for a in names:
            seq = [_finite(p, f"pay_probability[{r}][{a}]", minimum=0, maximum=1) for p in row[a]]
            if draws is None:
                draws = len(seq)
            if not seq or len(seq) != draws:
                raise ValueError("every invoice and action needs the same number of draws")
            P[(r, a)] = seq
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        j = int(rng.integers(draws))
        u = rng.random(len(refs))
        out.append({r: {a: bool(u[n] < P[(r, a)][j]) for a in names} for n, r in enumerate(refs)})
    return out


def simulate_collections(
    invoices: Sequence[OverdueInvoice],
    chosen: Mapping[str, str],
    paid: Mapping[str, Mapping[str, bool]],
    *,
    actions: Sequence[ChaseAction] = (),
) -> dict:
    """Score one choice of action per invoice against one set of outcomes.

    ``chosen[invoice]`` is the action given (an invoice left out gets nothing
    recorded and counts as not chased); ``paid[invoice][action]`` says whether
    the invoice is paid within the window under that action (a scenario from
    :func:`uplift_scenarios`, or the known outcomes of synthetic held-out
    data). With ``actions`` the minutes and costs are added up too.
    ``net_cents`` = cash collected minus action costs.
    """
    by = {a.name: a for a in actions}
    cash = paid_n = minutes = cost = 0
    contacts = {}
    for inv in invoices:
        a = chosen.get(inv.ref)
        if a is None:
            continue
        if a not in paid.get(inv.ref, {}):
            raise ValueError(f"no outcome for {inv.ref} under {a}")
        contacts[a] = contacts.get(a, 0) + 1
        if paid[inv.ref][a]:
            cash += inv.amount_cents
            paid_n += 1
        if a in by:
            minutes += by[a].minutes
            cost += by[a].cost_cents
        elif actions:
            raise ValueError(f"unknown action {a}")
    return {"cash_cents": cash, "paid_invoices": paid_n, "contacts": contacts, "minutes": minutes,
            "cost_cents": cost, "net_cents": cash - cost}


def biggest_first_rule(
    invoices: Sequence[OverdueInvoice],
    *,
    minutes_per_day: int,
    call_minutes: int,
    call: str = "call",
    default: str = "email",
) -> dict[str, str]:
    """The incumbent rule: call the biggest overdue balances first (one call per
    customer) until the minutes run out; everyone else gets the default email."""
    _whole(minutes_per_day, "minutes_per_day")
    _whole(call_minutes, "call_minutes", minimum=1)
    left, called, out = minutes_per_day, set(), {}
    for inv in sorted(invoices, key=lambda i: (-i.amount_cents, i.ref)):
        if left >= call_minutes and inv.customer not in called:
            out[inv.ref] = call
            called.add(inv.customer)
            left -= call_minutes
        else:
            out[inv.ref] = default
    return out


def plan_collections(
    invoices: Sequence[OverdueInvoice],
    actions: Sequence[ChaseAction],
    outcomes: Sequence[Mapping[str, Mapping[str, bool]]],
    *,
    minutes_per_day: int,
    cash_target_cents: int | None = None,
    target_probability: float = 0.9,
    offer_budget_cents: int | None = None,
    time_limit_seconds: float = 60.0,
) -> CollectionPlan:
    """Choose one action per invoice for today's chasing, maximising expected cash net of action costs.

    Decision: x_ia = 1 if invoice i gets action a (exactly one per invoice).
    With K scenarios and W_iak = 1 when invoice i is paid under action a in
    scenario k (from :func:`uplift_scenarios`), amount m_i and action cost c_a:

        max (1/K) sum_k sum_ia m_i W_iak x_ia - sum_ia c_a x_ia   (- a thousandth of a cent per minute, a tie-break)

    subject to sum_a x_ia = 1; sum_ia minutes_a x_ia <= minutes_per_day;
    per customer, sum over its invoices and the actions with minutes of x_ia <= 1
    (at most one call per customer); sum_ia c_a x_ia <= offer_budget_cents;
    disputed invoices get no action that costs money; and with a cash target T,
    a binary v_k per scenario: sum_ia m_i W_iak x_ia + T v_k >= T and
    sum_k v_k <= floor((1 - target_probability) K), so in at least that share of
    the scenarios the cash covers T. INFEASIBLE when no choice reaches the target
    that often. Solved exactly by HiGHS (to its default MIP gap). The plan is a
    proposal for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    _check(invoices, actions)
    _whole(minutes_per_day, "minutes_per_day")
    if not outcomes or len(outcomes) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} outcome scenarios")
    for sc in outcomes:
        for inv in invoices:
            row = sc.get(inv.ref)
            if row is None or any(a.name not in row for a in actions):
                raise ValueError(f"every scenario needs an outcome for {inv.ref} under every action")
    if cash_target_cents is not None:
        _whole(cash_target_cents, "cash_target_cents")
    _finite(target_probability, "target_probability", minimum=0, maximum=1)
    if offer_budget_cents is not None:
        _whole(offer_budget_cents, "offer_budget_cents")
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)

    N, A, K = len(invoices), len(actions), len(outcomes)
    W = np.array([[[1.0 if outcomes[k][inv.ref][a.name] else 0.0 for k in range(K)] for a in actions] for inv in invoices])
    amount = np.array([inv.amount_cents for inv in invoices], float)
    X = lambda i, a: i * A + a  # noqa: E731
    v0 = N * A
    chance = cash_target_cents is not None and cash_target_cents > 0
    nv = v0 + (K if chance else 0)
    if nv > MAX_VARIABLES:
        raise ValueError("plan too large; use fewer invoices or scenarios")
    obj = np.zeros(nv)
    lower, upper = np.zeros(nv), np.ones(nv)
    integrality = np.ones(nv, dtype=int)
    for i in range(N):
        for a, act in enumerate(actions):
            obj[X(i, a)] = -(amount[i] * W[i, a].mean() - act.cost_cents) + TIE_BREAK_CENTS_PER_MINUTE * act.minutes
            if not _allowed(invoices[i], act):
                upper[X(i, a)] = 0

    rows, cols, vals, lb, ub = [], [], [], [], []

    def row(entries, low, high):
        r = len(lb)
        for col, val in entries:
            rows.append(r)
            cols.append(col)
            vals.append(val)
        lb.append(low)
        ub.append(high)

    for i in range(N):  # exactly one action per invoice
        row([(X(i, a), 1.0) for a in range(A)], 1.0, 1.0)
    row([(X(i, a), float(act.minutes)) for i in range(N) for a, act in enumerate(actions) if act.minutes],
        -np.inf, float(minutes_per_day))
    customers = {}
    for i, inv in enumerate(invoices):
        customers.setdefault(inv.customer, []).append(i)
    for members in customers.values():  # at most one call per customer
        entries = [(X(i, a), 1.0) for i in members for a, act in enumerate(actions) if act.minutes]
        if len(members) > 1 and entries:
            row(entries, -np.inf, 1.0)
    if offer_budget_cents is not None:
        entries = [(X(i, a), float(act.cost_cents)) for i in range(N) for a, act in enumerate(actions) if act.cost_cents]
        if entries:
            row(entries, -np.inf, float(offer_budget_cents))
    if chance:
        T = float(cash_target_cents)
        for k in range(K):
            row([(X(i, a), amount[i] * W[i, a, k]) for i in range(N) for a in range(A) if W[i, a, k]] + [(v0 + k, T)], T, np.inf)
        row([(v0 + k, 1.0) for k in range(K)], -np.inf, float(math.floor((1 - target_probability) * K + 1e-9)))

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), nv)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return CollectionPlan(status, None, None, None, None, scenarios=K)
    x = result.x
    chosen = {}
    for i, inv in enumerate(invoices):
        a = max(range(A), key=lambda a: x[X(i, a)])
        chosen[inv.ref] = actions[a].name
    default = next(a.name for a in actions if a.minutes == 0 and a.cost_cents == 0)
    runs = [simulate_collections(invoices, chosen, sc, actions=actions) for sc in outcomes]
    base = [simulate_collections(invoices, {inv.ref: default for inv in invoices}, sc)["cash_cents"] for sc in outcomes]
    target = cash_target_cents or 0
    return CollectionPlan(
        status, chosen,
        expected_cash_cents=float(np.mean([r["cash_cents"] for r in runs])),
        cash_target_probability=float(np.mean([r["cash_cents"] >= target for r in runs])),
        minutes_used=runs[0]["minutes"], cost_cents=runs[0]["cost_cents"],
        default_cash_cents=float(np.mean(base)), scenarios=K,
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
