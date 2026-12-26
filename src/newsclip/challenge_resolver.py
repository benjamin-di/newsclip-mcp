"""Application compatibility over shared challenge mechanics."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from signin_window.automation.challenges import ChallengeMechanicError
from signin_window.automation.resolver import (
    ChallengeBlockReason as ChallengeBlockReason,
)
from signin_window.automation.resolver import ChallengeResolution as ChallengeResolution
from signin_window.automation.resolver import (
    ChallengeResolutionStatus as ChallengeResolutionStatus,
)
from signin_window.automation.resolver import ChallengeResolver as _Resolver
from signin_window.automation.resolver import (
    StableSurfaceClearProbe as _StableSurfaceClearProbe,
)

from .challenge_detection import detect_challenge
from .timing import TimingStep, timing_step

MIN_VIABLE_CHALLENGE_SECONDS = 1.0

_ACTIVE_CHALLENGE_DEADLINE: ContextVar[tuple[float, Callable[[], float]] | None] = (
    ContextVar("newsclip_challenge_deadline", default=None)
)
_ACTIVE_CHALLENGE_BROWSER: ContextVar[object | None] = ContextVar(
    "newsclip_challenge_browser", default=None
)


@contextmanager
def challenge_deadline(
    deadline: float,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> Iterator[None]:
    """Bound challenge mechanics to an outer monotonic deadline."""

    if not math.isfinite(deadline):
        raise ValueError("challenge deadline must be finite")
    outer = _ACTIVE_CHALLENGE_DEADLINE.get()
    if outer is not None:
        outer_deadline, outer_clock = outer
        outer_remaining = outer_deadline - outer_clock()
        inner_remaining = deadline - clock()
        selected = outer if outer_remaining <= inner_remaining else (deadline, clock)
    else:
        selected = (deadline, clock)
    token = _ACTIVE_CHALLENGE_DEADLINE.set(selected)
    try:
        yield
    finally:
        _ACTIVE_CHALLENGE_DEADLINE.reset(token)


def remaining_challenge_budget(browser: object | None = None) -> float | None:
    """Return remaining seconds for challenge work from browser or active deadline."""

    candidates: list[float] = []
    target = browser if browser is not None else _ACTIVE_CHALLENGE_BROWSER.get()
    if target is not None:
        remaining_fn = getattr(target, "remaining_budget_seconds", None)
        if callable(remaining_fn):
            value = remaining_fn()
            if isinstance(value, int | float) and math.isfinite(value):
                candidates.append(float(value))
    active = _ACTIVE_CHALLENGE_DEADLINE.get()
    if active is not None:
        deadline, clock = active
        remaining = deadline - clock()
        if math.isfinite(remaining):
            candidates.append(float(remaining))
    return min(candidates) if candidates else None


def effective_challenge_wall_budget(
    default_budget: float,
    browser: object | None = None,
) -> float:
    """Cap a mechanic's wall budget to any remaining browser/challenge deadline."""

    remaining = remaining_challenge_budget(browser)
    if remaining is None:
        return default_budget
    return max(0.0, min(default_budget, remaining))


class StableSurfaceClearProbe(_StableSurfaceClearProbe):
    def __init__(
        self,
        browser: object,
        vendor,
        *,
        detector=detect_challenge,
        **kwargs,
    ):
        super().__init__(browser, vendor, detector=detector, **kwargs)


class ChallengeResolver(_Resolver):
    def __init__(
        self,
        mechanics,
        *,
        min_viable_seconds: float = MIN_VIABLE_CHALLENGE_SECONDS,
        **kwargs,
    ):
        if not math.isfinite(min_viable_seconds) or min_viable_seconds < 0:
            raise ValueError("minimum viable challenge seconds must be non-negative")
        self._min_viable_seconds = float(min_viable_seconds)
        kwargs.setdefault("detector", detect_challenge)
        super().__init__(mechanics, step=self._challenge_step, **kwargs)

    @contextmanager
    def _challenge_step(self) -> Iterator[None]:
        remaining = remaining_challenge_budget(_ACTIVE_CHALLENGE_BROWSER.get())
        if remaining is not None and remaining < self._min_viable_seconds:
            raise ChallengeMechanicError(
                "insufficient browser operation budget for challenge"
            )
        with timing_step(TimingStep.CHALLENGE):
            yield

    def resolve(
        self,
        browser,
        mode,
        *,
        acceptance=None,
        acceptance_vendor=None,
    ) -> ChallengeResolution:
        token = _ACTIVE_CHALLENGE_BROWSER.set(browser)
        try:
            return super().resolve(
                browser,
                mode,
                acceptance=acceptance,
                acceptance_vendor=acceptance_vendor,
            )
        finally:
            _ACTIVE_CHALLENGE_BROWSER.reset(token)
