"""Booking Golden Loop: learned attendance feeding an exact overbooking plan.

The loop for a business that sells time in slots and loses money to no-shows
(a physio clinic, a dentist, a salon, a tutor, a trades firm's site visits):

1. learn the probability that each booked client turns up with a binary
   :mod:`lightbulb.learning` task (or any calibrated classifier), and keep the
   held-out days it never trained on; :func:`day_shifts` turns each of those
   days into one shift on the logit scale, so a day when everybody stayed home
   is remembered as such;
2. :func:`attendance_scenarios` draws equally likely show / no-show outcomes
   for tomorrow's clients: each scenario picks one past day's shift and applies
   it to every client at once, then draws each client's attendance;
3. :func:`plan_overbooking` chooses which waitlist clients to book into which
   slots, on top of the bookings already in the diary, to maximise expected
   revenue minus the cost of clients waiting, of overtime and of idle
   practitioner time, with an optional hard limit on the share of scenarios in
   which any client waits longer than the promise;
4. a person approves the diary; nothing here books, messages or charges.
   :func:`simulate_diary` scores any diary against who actually came, so the
   loop can be compared with the incumbent rule (:func:`one_per_slot_rule`:
   one client per slot, never overbook) on held-out days.

Time is in whole slots: each practitioner's slots have one length (minutes),
a client takes one slot, and clients are seen first come, first served. Money
is in integer cents. The solver is SciPy's ``milp`` (HiGHS), installed by
``lightbulb-sdk[workflow-learning]``. Every plan carries the solver status and
``external_action_authorized=False``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

__all__ = [
    "BookingRequest",
    "OverbookingPlan",
    "Slot",
    "attendance_scenarios",
    "day_shifts",
    "one_per_slot_rule",
    "plan_overbooking",
    "simulate_diary",
]

MAX_REQUESTS = 400
MAX_SLOTS = 400
MAX_SCENARIOS = 1000
MAX_VARIABLES = 400_000
MAX_SHIFT = 6.0
APPROVAL_NOTE = "Proposal for human approval; it does not book, message or charge anyone."


def _require_scipy():
    try:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError("Install lightbulb-sdk[workflow-learning] to use booking planning.") from exc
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


def _logit(p):
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.log(p / (1 - p))


def _sigmoid(z):
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


# --------------------------------------------------------------------------- diary


@dataclass(frozen=True)
class Slot:
    """One appointment slot: ``order`` is its position in the practitioner's
    day (slots are seen in increasing order); every slot of a practitioner
    has the same length in ``minutes``."""

    ref: str
    practitioner: str
    order: int
    minutes: int

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("slot ref required")
        if not isinstance(self.practitioner, str) or not self.practitioner:
            raise ValueError("slot practitioner required")
        _whole(self.order, "order")
        _whole(self.minutes, "minutes", minimum=1)


@dataclass(frozen=True)
class BookingRequest:
    """One client: ``show_probability`` is the learned chance they turn up.

    A request with ``slot_ref`` is a booking already in the diary and stays in
    that slot. A request without one is on the waitlist: the planner may book
    it into one of ``allowed_slots`` (any slot when empty) or leave it out.
    ``value_cents`` is what an attended appointment earns.
    """

    ref: str
    show_probability: float
    value_cents: int
    slot_ref: str | None = None
    allowed_slots: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.ref, str) or not self.ref:
            raise ValueError("request ref required")
        _finite(self.show_probability, "show_probability", minimum=0, maximum=1)
        _whole(self.value_cents, "value_cents")
        object.__setattr__(self, "allowed_slots", tuple(self.allowed_slots))
        if self.slot_ref is not None and self.allowed_slots:
            raise ValueError("a booked request has a slot; allowed_slots is for the waitlist")

    @property
    def booked(self) -> bool:
        return self.slot_ref is not None


def _check_diary(requests, slots, max_per_slot=None):
    if not slots or len(slots) > MAX_SLOTS:
        raise ValueError(f"provide between 1 and {MAX_SLOTS} slots")
    if not requests or len(requests) > MAX_REQUESTS:
        raise ValueError(f"provide between 1 and {MAX_REQUESTS} requests")
    if any(not isinstance(s, Slot) for s in slots) or any(not isinstance(r, BookingRequest) for r in requests):
        raise ValueError("slots must be Slot and requests BookingRequest objects")
    by_ref = {s.ref: s for s in slots}
    if len(by_ref) != len(slots):
        raise ValueError("duplicate slot ref")
    if len({r.ref for r in requests}) != len(requests):
        raise ValueError("duplicate request ref")
    days = {}
    for s in slots:
        day = days.setdefault(s.practitioner, {"minutes": s.minutes, "orders": set()})
        if s.minutes != day["minutes"]:
            raise ValueError(f"every slot of {s.practitioner} must have the same length")
        if s.order in day["orders"]:
            raise ValueError(f"{s.practitioner} has two slots with order {s.order}")
        day["orders"].add(s.order)
    load = {}
    for r in requests:
        for ref in (r.slot_ref,) if r.booked else r.allowed_slots:
            if ref not in by_ref:
                raise ValueError(f"{r.ref} names unknown slot {ref}")
        if r.booked:
            load[r.slot_ref] = load.get(r.slot_ref, 0) + 1
    if max_per_slot is not None and any(n > max_per_slot for n in load.values()):
        raise ValueError("the diary already has more bookings in a slot than max_per_slot")
    # practitioner -> slots in the order they are seen
    return by_ref, {p: sorted((s for s in slots if s.practitioner == p), key=lambda s: s.order) for p in days}


def one_per_slot_rule(requests: Sequence[BookingRequest], slots: Sequence[Slot]) -> dict[str, str | None]:
    """The incumbent rule: bookings stay where they are, each still-empty slot
    takes the first waitlist client (in list order) who can come then, and
    nobody is ever double-booked."""
    by_ref, _ = _check_diary(requests, slots)
    taken = {r.slot_ref for r in requests if r.booked}
    out = {}
    for r in requests:
        if r.booked:
            out[r.ref] = r.slot_ref
            continue
        free = [s.ref for s in sorted(slots, key=lambda s: (s.order, s.practitioner, s.ref))
                if s.ref not in taken and (not r.allowed_slots or s.ref in r.allowed_slots)]
        out[r.ref] = free[0] if free else None
        if free:
            taken.add(free[0])
    return out


# --------------------------------------------------------------------------- attendance


def day_shifts(days: Sequence[Sequence[tuple[float, int]]]) -> list[float]:
    """One logit-scale shift per held-out day.

    ``days`` holds, for each day the classifier never trained on, its
    (predicted probability, attended 0/1) pairs. The shift d solves
    sum_i sigmoid(logit(p_i) + d) = sum_i y_i (found by bisection, bounded at
    +/-6; a day when everybody or nobody came is counted as if half a client
    had done otherwise, so its shift stays finite): how much more or less
    likely than predicted everybody was to come that day. A list of shifts centred near zero says the model was calibrated
    on average; their spread is the day-to-day risk the plan must carry.
    """
    shifts = []
    for day in days:
        pairs = [(_finite(p, "predicted", minimum=0, maximum=1), y) for p, y in day]
        if not pairs or any(y not in (0, 1) for _, y in pairs):
            raise ValueError("each day needs (probability, 0 or 1) pairs")
        # continuity correction: a day when everybody (or nobody) came counts as if half a client had not
        # (had), so its shift stays finite instead of running to the bound
        target = min(max(sum(y for _, y in pairs), 0.5), len(pairs) - 0.5)
        logits = [_logit(p) for p, _ in pairs]
        lo, hi = -MAX_SHIFT, MAX_SHIFT
        for _ in range(60):
            mid = (lo + hi) / 2
            if sum(_sigmoid(z + mid) for z in logits) < target:
                lo = mid
            else:
                hi = mid
        shifts.append(round((lo + hi) / 2, 6))
    return shifts


def attendance_scenarios(
    requests: Sequence[BookingRequest],
    day_logit_errors: Sequence[float] = (0.0,),
    *,
    scenarios: int = 200,
    seed: int = 0,
) -> list[dict[str, int]]:
    """Equally likely show (1) / no-show (0) outcomes for every client.

    Scenario k picks one past day's logit shift d (from :func:`day_shifts`) and
    gives every client attendance ~ Bernoulli(sigmoid(logit(p_i) + d)), so a
    bad day is bad for everyone at once. With ``day_logit_errors=(0.0,)``
    clients are independent. This is an empirical (residual-resampling) model:
    it assumes the past days are exchangeable with the day being planned.
    Deterministic for a given seed.
    """
    import numpy as np

    _whole(scenarios, "scenarios", minimum=1)
    if scenarios > MAX_SCENARIOS:
        raise ValueError("scenario budget exceeded")
    if not requests or len({r.ref for r in requests}) != len(requests):
        raise ValueError("provide requests with distinct refs")
    shifts = [_finite(e, "day shift", minimum=-MAX_SHIFT, maximum=MAX_SHIFT) for e in day_logit_errors]
    if not shifts:
        raise ValueError("provide at least one day shift (0.0 for independent clients)")
    logits = np.array([_logit(r.show_probability) for r in requests])
    certain = {i: int(r.show_probability) for i, r in enumerate(requests) if r.show_probability in (0, 1)}
    rng = np.random.default_rng(seed)
    out = []
    for _ in range(scenarios):
        d = shifts[int(rng.integers(len(shifts)))]
        p = 1 / (1 + np.exp(-(logits + d)))
        shows = (rng.random(len(requests)) < p).astype(int)
        for i, v in certain.items():
            shows[i] = v
        out.append({r.ref: int(s) for r, s in zip(requests, shows)})
    return out


# --------------------------------------------------------------------------- scoring


def simulate_diary(
    requests: Sequence[BookingRequest],
    slots: Sequence[Slot],
    slot_of: Mapping[str, str | None],
    attended: Mapping[str, int],
    *,
    wait_cents_per_minute: float = 0.0,
    overtime_cents_per_minute: float = 0.0,
    idle_cents_per_minute: float = 0.0,
) -> dict:
    """Score a diary against who came, practitioner by practitioner.

    Clients are seen first come, first served, one per slot. With a_s arrivals
    for slot s and b_s clients still waiting when slot s ends,

        b_s = max(0, b_(s-1) + a_s - 1)                      (b_0 = 0)

    waiting = minutes x sum_s b_s (client-minutes spent waiting a slot),
    overtime = minutes x b_S (clients still waiting at the end are seen after
    the last slot), idle = minutes x (slots - arrivals + b_S). ``profit_cents``
    is the quantity :func:`plan_overbooking` maximises in expectation:

        revenue of attended clients - wait, overtime and idle costs
    """
    by_ref, days = _check_diary(requests, slots)
    costs = [_finite(c, n, minimum=0) for c, n in ((wait_cents_per_minute, "wait_cents_per_minute"),
                                                     (overtime_cents_per_minute, "overtime_cents_per_minute"),
                                                     (idle_cents_per_minute, "idle_cents_per_minute"))]
    arrivals = {s.ref: 0 for s in slots}
    revenue = seen = booked = 0
    for r in requests:
        where = slot_of.get(r.ref)
        if r.booked and where != r.slot_ref:
            raise ValueError(f"{r.ref} is booked in {r.slot_ref}")
        if where is None:
            continue
        if where not in by_ref or (r.allowed_slots and where not in r.allowed_slots):
            raise ValueError(f"{r.ref} cannot be booked into {where}")
        booked += 1
        came = attended.get(r.ref)
        if came not in (0, 1):
            raise ValueError(f"attended[{r.ref}] must be 0 or 1")
        if came:
            arrivals[where] += 1
            revenue += r.value_cents
            seen += 1
    wait = overtime = idle = 0
    longest = 0
    per = {}
    for p, day in days.items():
        b = w = 0
        for s in day:
            b = max(0, b + arrivals[s.ref] - 1)
            w += b
            longest = max(longest, b)
        came = sum(arrivals[s.ref] for s in day)
        m = day[0].minutes
        per[p] = {"waiting_minutes": m * w, "overtime_minutes": m * b, "idle_minutes": m * (len(day) - came + b),
                  "attended": came, "slots": len(day)}
        wait += m * w
        overtime += m * b
        idle += m * (len(day) - came + b)
    cost = costs[0] * wait + costs[1] * overtime + costs[2] * idle
    return {"booked": booked, "attended": seen, "revenue_cents": revenue, "waiting_minutes": wait,
            "overtime_minutes": overtime, "idle_minutes": idle, "longest_queue": longest,
            "by_practitioner": per, "cost_cents": cost, "profit_cents": revenue - cost}


# --------------------------------------------------------------------------- plan


@dataclass(frozen=True)
class OverbookingPlan:
    status: str
    slot_of: dict[str, str | None] | None
    extras: list[str] | None
    declined: list[str] | None
    expected_profit_cents: float | None
    expected_revenue_cents: float | None
    expected_attended: float | None
    expected_waiting_minutes: float | None
    expected_overtime_minutes: float | None
    expected_idle_minutes: float | None
    wait_promise_share: float | None
    scenarios: int
    mip_gap: float | None = None
    approval: str = APPROVAL_NOTE
    external_action_authorized: bool = False


def plan_overbooking(
    requests: Sequence[BookingRequest],
    slots: Sequence[Slot],
    attendance: Sequence[Mapping[str, int]],
    *,
    wait_cents_per_minute: float,
    overtime_cents_per_minute: float,
    idle_cents_per_minute: float,
    max_per_slot: int = 2,
    max_extra_per_practitioner: int | None = None,
    max_wait_slots: int = 1,
    max_wait_share: float | None = None,
    time_limit_seconds: float = 60.0,
) -> OverbookingPlan:
    """Book waitlist clients into slots, maximising expected profit over scenarios.

    Decision: x_rs = 1 if waitlist client r is booked into slot s (one of its
    allowed slots), sum_s x_rs <= 1 (0 leaves r on the waitlist); bookings
    already in the diary are fixed. In scenario k, xi_rk is 1 if r comes, so
    a_sk = sum_r xi_rk x_rs (+ booked clients who come) arrive for slot s. For
    each practitioner's slots in order, the queue b_sk >= 0 satisfies

        b_sk >= b_(s-1)k + a_sk - 1                        (one client per slot)

    and, every slot of a practitioner lasting m minutes, the objective is

        max (1/K) sum_k [ sum_r v_r xi_rk - c_w m sum_s b_sk - (c_o + c_i) m b_Sk
                          - c_i m (S - sum_s a_sk) ]

    revenue minus waiting, overtime and idle cost. Every b carries a positive
    cost, so at the optimum b equals the first-come-first-served queue exactly.
    Capacity: sum_r x_rs + booked_s <= max_per_slot and at most
    ``max_extra_per_practitioner`` waitlist clients per practitioner. With
    ``max_wait_share`` a binary w_k marks scenarios allowed to break the wait
    promise, b_sk <= max_wait_slots + M w_k and sum_k w_k <= floor(share x K):
    in the other scenarios nobody waits more than ``max_wait_slots`` slots.
    A two-stage stochastic MILP solved exactly (to HiGHS's default MIP gap).
    The plan is a proposal for a person.
    """
    np, Bounds, LinearConstraint, milp, coo_matrix = _require_scipy()
    _whole(max_per_slot, "max_per_slot", minimum=1)
    by_ref, days = _check_diary(requests, slots, max_per_slot)
    cw = _finite(wait_cents_per_minute, "wait_cents_per_minute", minimum=0)
    co = _finite(overtime_cents_per_minute, "overtime_cents_per_minute", minimum=0)
    ci = _finite(idle_cents_per_minute, "idle_cents_per_minute", minimum=0)
    if cw + co + ci <= 0:
        raise ValueError("at least one of the wait, overtime and idle costs must be positive")
    if cw <= 0 or co + ci <= 0:
        raise ValueError("wait_cents_per_minute and overtime or idle cost must be positive so the queue is exact")
    _whole(max_wait_slots, "max_wait_slots")
    if max_extra_per_practitioner is not None:
        _whole(max_extra_per_practitioner, "max_extra_per_practitioner")
    if max_wait_share is not None and not 0 <= _finite(max_wait_share, "max_wait_share") < 1:
        raise ValueError("max_wait_share must be in [0, 1)")
    _finite(time_limit_seconds, "time_limit_seconds", minimum=0.01)
    if not attendance or len(attendance) > MAX_SCENARIOS:
        raise ValueError(f"provide between 1 and {MAX_SCENARIOS} attendance scenarios")
    for sc in attendance:
        if any(sc.get(r.ref) not in (0, 1) for r in requests):
            raise ValueError("each scenario needs 0 or 1 for every request")
    K = len(attendance)
    waitlist = [r for r in requests if not r.booked]
    booked_in = {s.ref: [r for r in requests if r.slot_ref == s.ref] for s in slots}
    order = [s for p in days for s in days[p]]  # practitioner by practitioner, slots in order
    pos = {s.ref: i for i, s in enumerate(order)}
    last = {days[p][-1].ref for p in days}
    nS = len(order)

    # variable layout: [x_rs for each waitlist client and allowed slot] [b_sk] [w_k]
    xs = [(i, s.ref) for i, r in enumerate(waitlist) for s in order if not r.allowed_slots or s.ref in r.allowed_slots]
    nx = len(xs)
    b0 = nx
    w0 = b0 + nS * K
    nw = K if max_wait_share is not None else 0
    n = w0 + nw
    if n > MAX_VARIABLES:
        raise ValueError("plan too large; use fewer scenarios or allowed slots")
    xi = np.array([[sc[r.ref] for sc in attendance] for r in waitlist], float).reshape(len(waitlist), K)
    minutes = {s.ref: s.minutes for s in order}

    obj = np.zeros(n)
    for j, (i, sref) in enumerate(xs):  # minimise minus profit
        obj[j] = -(waitlist[i].value_cents + ci * minutes[sref]) * xi[i].mean()
    for s in order:
        m = minutes[s.ref]
        coef = cw * m + ((co + ci) * m if s.ref in last else 0.0)
        obj[b0 + pos[s.ref] * K: b0 + (pos[s.ref] + 1) * K] = coef / K
    lower = np.zeros(n)
    upper = np.full(n, np.inf)
    upper[:nx] = 1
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

    by_client = {}
    by_slot = {}
    for j, (i, sref) in enumerate(xs):
        by_client.setdefault(i, []).append(j)
        by_slot.setdefault(sref, []).append(j)
    for i in range(len(waitlist)):  # each waitlist client booked at most once
        if by_client.get(i):
            row([(j, 1.0) for j in by_client[i]], 0.0, 1.0)
    for s in order:  # slot capacity
        if by_slot.get(s.ref):
            row([(j, 1.0) for j in by_slot[s.ref]], 0.0, float(max_per_slot - len(booked_in[s.ref])))
    if max_extra_per_practitioner is not None:
        for p in days:
            mine = [j for s in days[p] for j in by_slot.get(s.ref, [])]
            if mine:
                row([(j, 1.0) for j in mine], 0.0, float(max_extra_per_practitioner))
    big = float(max_per_slot * nS)
    for p in days:  # the queue, scenario by scenario
        for idx, s in enumerate(days[p]):
            for k in range(K):
                fixed = sum(attendance[k][r.ref] for r in booked_in[s.ref])
                entries = [(b0 + pos[s.ref] * K + k, 1.0)] + [(j, -xi[xs[j][0], k]) for j in by_slot.get(s.ref, []) if xi[xs[j][0], k]]
                if idx:
                    entries.append((b0 + pos[days[p][idx - 1].ref] * K + k, -1.0))
                row(entries, float(fixed - 1), np.inf)
                if nw:
                    row([(b0 + pos[s.ref] * K + k, 1.0), (w0 + k, -big)], -np.inf, float(max_wait_slots))
    if nw:
        row([(w0 + k, 1.0) for k in range(K)], 0.0, float(math.floor(max_wait_share * K + 1e-9)))

    matrix = coo_matrix((vals, (rows, cols)), shape=(len(lb), n)).tocsr()
    result = milp(c=obj, constraints=[LinearConstraint(matrix, np.array(lb), np.array(ub))],
                  integrality=integrality, bounds=Bounds(lower, upper),
                  options={"time_limit": float(time_limit_seconds), "presolve": True})
    status, usable = _status(result)
    if not usable:
        return OverbookingPlan(status, None, None, None, None, None, None, None, None, None, None, K)
    x = result.x
    slot_of = {r.ref: r.slot_ref for r in requests}
    for j, (i, sref) in enumerate(xs):
        if x[j] > 0.5:
            slot_of[waitlist[i].ref] = sref
    extras = [r.ref for r in waitlist if slot_of[r.ref] is not None]
    kw = dict(wait_cents_per_minute=cw, overtime_cents_per_minute=co, idle_cents_per_minute=ci)
    outcomes = [simulate_diary(requests, slots, slot_of, sc, **kw) for sc in attendance]
    mean = lambda key: float(np.mean([o[key] for o in outcomes]))  # noqa: E731
    return OverbookingPlan(
        status, slot_of, extras, [r.ref for r in waitlist if slot_of[r.ref] is None],
        expected_profit_cents=mean("profit_cents"), expected_revenue_cents=mean("revenue_cents"),
        expected_attended=mean("attended"), expected_waiting_minutes=mean("waiting_minutes"),
        expected_overtime_minutes=mean("overtime_minutes"), expected_idle_minutes=mean("idle_minutes"),
        wait_promise_share=float(np.mean([o["longest_queue"] > max_wait_slots for o in outcomes])),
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
