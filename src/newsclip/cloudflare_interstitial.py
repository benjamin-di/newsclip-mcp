"""Bounded native passage and one checkbox action on a Cloudflare interstitial."""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from contextlib import suppress
from typing import Any
from urllib.parse import urlsplit

from .challenge_detection import detect_challenge
from .challenge_resolver import (
    effective_challenge_wall_budget,
    remaining_challenge_budget,
)
from .challenges import (
    ChallengeAcceptance,
    ChallengeAcceptanceProbe,
    ChallengeBrowser,
    ChallengeMechanicError,
    ChallengeState,
    ChallengeVendor,
    run_challenge_action,
)


def _browser_error_types() -> tuple[type[Exception], ...]:
    """Resolve Patchright's runtime error lazily so import works without it."""

    try:
        from patchright.sync_api import Error as patchright_error
    except ImportError:
        return ()
    return (patchright_error,)


class CloudflareInterstitialMechanic:
    """Wait for native clearance, clicking at most one verified checkbox."""

    vendor = ChallengeVendor.CLOUDFLARE_INTERSTITIAL

    def __init__(
        self,
        *,
        wall_budget_seconds: float = 15,
        poll_seconds: float = 0.25,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if (
            not math.isfinite(wall_budget_seconds)
            or wall_budget_seconds <= 0
            or wall_budget_seconds > 30
        ):
            raise ValueError(
                "Cloudflare interstitial wall budget must be within (0, 30] seconds"
            )
        if (
            not math.isfinite(poll_seconds)
            or poll_seconds <= 0
            or poll_seconds > min(1, wall_budget_seconds)
        ):
            raise ValueError(
                "Cloudflare interstitial poll interval must be positive, "
                "at most one second, and no longer than the wall budget"
            )
        self._wall_budget = wall_budget_seconds
        self._poll_seconds = poll_seconds
        self._clock = clock or time.monotonic

    def has_actionable_surface(self, browser: ChallengeBrowser) -> bool:
        """Whether this is an interstitial we can await or act on."""

        detection = detect_challenge(browser)
        return (
            detection.vendor is self.vendor
            and detection.state is ChallengeState.INTERACTIVE
        )

    def _remaining_seconds(self, deadline: float, browser: ChallengeBrowser) -> float:
        remaining = deadline - self._clock()
        op_remaining = remaining_challenge_budget(browser)
        if op_remaining is not None:
            remaining = min(remaining, op_remaining)
        return remaining

    def solve(
        self,
        browser: ChallengeBrowser,
        acceptance: ChallengeAcceptanceProbe,
    ) -> ChallengeAcceptance:
        """A click is an attempt, never evidence that Cloudflare accepted it."""

        wall_budget = effective_challenge_wall_budget(self._wall_budget, browser)
        if wall_budget <= 0:
            return acceptance.observe()
        deadline = self._clock() + wall_budget
        dispatched = False
        observed = acceptance.observe()
        while not observed.accepted:
            remaining = self._remaining_seconds(deadline, browser)
            if remaining <= 0:
                break
            target = None if dispatched else self._checkbox(browser, deadline=deadline)
            if target is not None:
                frame, element = target
                try:
                    # Bind the action to this element, never a replacement locator.
                    observed = acceptance.observe()
                    if observed.accepted:
                        break

                    def _expired() -> bool:
                        return self._remaining_seconds(deadline, browser) <= 0

                    if (
                        not _expired()
                        and self.has_actionable_surface(browser)
                        and not _expired()
                        and not frame.is_detached()
                        and not _expired()
                        and self._cloudflare_frame(frame)
                        and self._checkbox_ready(element, is_expired=_expired)
                    ):
                        capture = getattr(
                            browser, "capture_diagnostic_screenshot", None
                        )
                        if callable(capture):
                            capture_timeout_ms = int(
                                min(
                                    500,
                                    self._remaining_seconds(deadline, browser) * 1000,
                                )
                            )
                            if capture_timeout_ms > 0:
                                capture(
                                    "cloudflare-checkbox",
                                    timeout_ms=capture_timeout_ms,
                                )
                        observed = acceptance.observe()
                        if observed.accepted:
                            break
                        remaining = self._remaining_seconds(deadline, browser)
                        if int(min(1000, remaining * 1000)) <= 0:
                            break

                        def _click_checkbox(target_element: Any = element) -> None:
                            nonlocal dispatched
                            fresh_remaining = self._remaining_seconds(deadline, browser)
                            click_timeout_ms = int(min(1000, fresh_remaining * 1000))
                            if click_timeout_ms <= 0:
                                return
                            dispatched = True
                            target_element.click(timeout=click_timeout_ms)

                        run_challenge_action(browser, _click_checkbox)
                except _browser_error_types() as error:
                    if dispatched:
                        # A timeout after dispatch is ambiguous; do not try again.
                        raise ChallengeMechanicError(
                            "Cloudflare checkbox action did not complete"
                        ) from error
                finally:
                    with suppress(*_browser_error_types()):
                        element.dispose()
            remaining = self._remaining_seconds(deadline, browser)
            if remaining <= 0:
                break
            browser.page.wait_for_timeout(min(self._poll_seconds, remaining) * 1000)
            observed = acceptance.observe()
        return observed

    @staticmethod
    def _cloudflare_frame(frame: Any) -> bool:
        url = urlsplit(frame.url)
        return (
            url.scheme == "https"
            and url.hostname == "challenges.cloudflare.com"
            and url.path.startswith("/cdn-cgi/challenge-platform/")
        )

    @staticmethod
    def _checkbox_ready(
        element: Any,
        *,
        is_expired: Callable[[], bool],
    ) -> bool:
        if is_expired() or not element.is_visible():
            return False
        if is_expired() or not element.is_enabled():
            return False
        if is_expired() or element.is_checked():
            return False
        return not is_expired()

    def _checkbox(
        self,
        browser: ChallengeBrowser,
        *,
        deadline: float | None = None,
    ) -> tuple[Any, Any] | None:
        """Use native shadow-piercing selectors, never guessed page coordinates."""

        def _expired() -> bool:
            if deadline is not None:
                return self._remaining_seconds(deadline, browser) <= 0
            op_remaining = remaining_challenge_budget(browser)
            return op_remaining is not None and op_remaining <= 0

        if _expired():
            return None
        frames = getattr(browser.page, "frames", ())
        candidates: list[tuple[Any, Any]] = []
        try:
            for frame in frames:
                if _expired():
                    return None
                if (
                    frame.is_detached()
                    or _expired()
                    or not self._cloudflare_frame(frame)
                ):
                    continue
                if _expired():
                    return None
                handles = list(
                    frame.locator(
                        'input[type="checkbox"], [role="checkbox"]'
                    ).element_handles()
                )
                for index, element in enumerate(handles):
                    if _expired():
                        for leftover in handles[index:]:
                            with suppress(*_browser_error_types()):
                                leftover.dispose()
                        return None
                    if self._checkbox_ready(element, is_expired=_expired):
                        candidates.append((frame, element))
                    else:
                        element.dispose()
                        if _expired():
                            for leftover in handles[index + 1 :]:
                                with suppress(*_browser_error_types()):
                                    leftover.dispose()
                            return None
            if len(candidates) == 1:
                return candidates.pop()
            return None
        except _browser_error_types():
            # Native passage can replace a frame while it is being inspected.
            return None
        finally:
            for _, element in candidates:
                with suppress(*_browser_error_types()):
                    element.dispose()


__all__ = ["CloudflareInterstitialMechanic"]
