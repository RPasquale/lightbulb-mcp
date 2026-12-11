"""Choose payroll exceptions for one human review window. Never authorizes payment."""
from dataclasses import dataclass
from math import isfinite
from typing import Mapping, Sequence


def _conformal(errors, alpha):
    # Imported on use: lightbulb.learning needs the optional numpy/scipy/scikit-learn extra,
    # and importing this module must not.
    try:
        from .learning.models import conformal
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise ImportError(
            "Install lightbulb-sdk[workflow-learning] to use payroll review planning."
        ) from exc
    return conformal(errors, alpha)


@dataclass(frozen=True)
class ReviewCase:
    ref: str
    kind: str
    priority: int


@dataclass(frozen=True)
class ReviewPlan:
    selected: tuple[str, ...]
    deferred: tuple[str, ...]
    unknown_duration: tuple[str, ...]
    minutes: int
    priority: int


def plan_payroll_review(cases: Sequence[ReviewCase],
                        historical_minutes: Mapping[str, Sequence[int]], *,
                        budget_minutes: int, alpha: float = 0.2) -> ReviewPlan:
    """Maximize total priority under a budget of estimated review minutes.

    Supply completed historical reviews available before this decision, grouped
    by kind. The one-sided empirical order statistic targets marginal coverage
    for one exchangeable case, not joint coverage of the selected batch.
    Unknown or insufficient history leaves a case for manual triage.
    Equal-value plans prefer less time, then stable input order.
    """
    if type(budget_minutes) is not int or not 0 <= budget_minutes <= 1440:
        raise ValueError("budget_minutes must be an integer in [0, 1440]")
    if not isfinite(alpha) or not 0 < alpha < 1:
        raise ValueError("alpha must be in (0, 1)")
    if len({case.ref for case in cases}) != len(cases):
        raise ValueError("duplicate case ref")
    estimates = {}
    for kind, durations in historical_minutes.items():
        if any(type(value) is not int or value < 1 for value in durations):
            raise ValueError("observed durations must be positive whole minutes")
        bound = _conformal(durations, alpha) if len(durations) else None
        estimates[kind] = None if bound is None else int(bound)

    # Exact 0/1 knapsack. Snapshot each layer so a case can enter only once.
    states = {0: (0, ())}
    unknown = []
    for index, case in enumerate(cases):
        if not case.ref or not case.kind or type(case.priority) is not int or case.priority < 1:
            raise ValueError("each case needs a ref, kind and positive integer priority")
        duration = estimates.get(case.kind)
        if duration is None:
            unknown.append(case.ref)
            continue
        for used, (value, indices) in list(states.items()):
            minutes = used + duration
            score = value + case.priority
            if minutes <= budget_minutes and (minutes not in states or score > states[minutes][0]):
                states[minutes] = score, indices + (index,)
    minutes = max(states, key=lambda used: (states[used][0], -used))
    value, indices = states[minutes]
    selected = tuple(cases[index].ref for index in indices)
    remaining = set(selected) | set(unknown)
    return ReviewPlan(selected, tuple(c.ref for c in cases if c.ref not in remaining),
                      tuple(unknown), minutes, value)
