"""Bounded DataDome passage: native Device Check wait, optional slider drags."""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from typing import Protocol
from urllib.parse import urlsplit

from .challenge_resolver import (
    effective_challenge_wall_budget,
    remaining_challenge_budget,
)
from .challenges import (
    ChallengeAcceptance,
    ChallengeAcceptanceProbe,
    ChallengeBrowser,
    ChallengeVendor,
    run_challenge_action,
)


class _SliderControl(Protocol):
    def bounding_box(self, **kwargs: object) -> Mapping[str, float] | None: ...


class DataDomeSliderMechanic:
    """Wait for native passage, dragging at most ``max_drags`` sliders.

    DataDome serves two blocking surfaces in the same captcha-delivery frame:
    the Device Check interstitial (``rt: 'i'``, "Verifying the device...")
    that clears itself once its script accepts the browser, and the slider
    captcha. With no slider in view this mechanic only polls, so the Device
    Check gets its native passage. ``max_drags=0`` is the passive form: a
    provider approved for passage only never touches a captcha and fails
    closed as soon as one appears.
    """

    vendor = ChallengeVendor.DATADOME

    def __init__(
        self,
        *,
        wall_budget_seconds: float = 60,
        max_drags: int = 2,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        if not math.isfinite(wall_budget_seconds) or wall_budget_seconds <= 0:
            raise ValueError("DataDome wall budget must be positive")
        if max_drags < 0 or max_drags > 3:
            raise ValueError("DataDome drag budget must be between 0 and 3")
        self._wall_budget = wall_budget_seconds
        self._max_drags = max_drags
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep

    @property
    def passive_only(self) -> bool:
        """True when this mechanic only awaits native passage."""

        return self._max_drags == 0

    def has_actionable_surface(self, browser: ChallengeBrowser) -> bool:
        """Find an actionable slider without dragging it.

        A contact-support hard block has no slider and must not spend the action
        budget polling for one."""

        remaining_ms: Callable[[], float | None] | None = (
            (
                lambda: (
                    None
                    if (rem := remaining_challenge_budget(browser)) is None
                    else rem * 1000.0
                )
            )
            if remaining_challenge_budget(browser) is not None
            else None
        )
        try:
            return (
                _find_slider_geometry(browser.page, remaining_ms=remaining_ms)
                is not None
            )
        except TypeError:
            return _find_slider_geometry(browser.page) is not None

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
        page = browser.page
        wall_budget = effective_challenge_wall_budget(self._wall_budget, browser)
        if wall_budget <= 0:
            return acceptance.observe()
        clamp_waits = remaining_challenge_budget(browser) is not None
        started = self._clock()
        deadline = started + wall_budget
        drags = 0
        while self._remaining_seconds(deadline, browser) > 0:
            observed = acceptance.observe()
            if observed.accepted:
                return observed
            remaining = self._remaining_seconds(deadline, browser)
            if remaining <= 0:
                return observed
            remaining_ms_fn: Callable[[], float | None] | None = (
                (lambda: self._remaining_seconds(deadline, browser) * 1000.0)
                if clamp_waits
                else None
            )
            try:
                geometry = _find_slider_geometry(page, remaining_ms=remaining_ms_fn)
            except TypeError:
                geometry = _find_slider_geometry(page)
            with suppress(Exception):
                recorder = getattr(browser, "record_challenge_surface", None)
                if callable(recorder):
                    recorder(actionable=geometry is not None)
            if geometry is None:
                remaining = self._remaining_seconds(deadline, browser)
                if remaining <= 0:
                    return observed
                wait_ms: float = min(250.0, remaining * 1000.0) if clamp_waits else 250
                if wait_ms <= 0:
                    return observed
                page.wait_for_timeout(wait_ms)
                continue
            if drags >= self._max_drags:
                break
            if self._remaining_seconds(deadline, browser) <= 0:
                break
            start_box, track_box = geometry
            start_x = float(start_box["x"] + start_box["width"] / 2)
            start_y = float(start_box["y"] + start_box["height"] / 2)
            end_x = float(track_box["x"] + track_box["width"] - 8)
            end_y = float(track_box["y"] + track_box["height"] / 2)
            path = (start_x, start_y, end_x, end_y)

            def drag(
                coordinates: tuple[float, float, float, float] = path,
            ) -> None:
                drag_start_x, drag_start_y, drag_end_x, drag_end_y = coordinates
                if clamp_waits and self._remaining_seconds(deadline, browser) <= 0:
                    return
                page.mouse.move(drag_start_x, drag_start_y, steps=8)
                if clamp_waits and self._remaining_seconds(deadline, browser) <= 0:
                    return
                page.mouse.down()
                try:
                    for index in range(1, 31):
                        if (
                            clamp_waits
                            and self._remaining_seconds(deadline, browser) <= 0
                        ):
                            break
                        progress = index / 30
                        eased = 1 - (1 - progress) ** 2
                        x = drag_start_x + (drag_end_x - drag_start_x) * eased
                        y = (
                            drag_start_y
                            + (drag_end_y - drag_start_y) * eased
                            + ((index % 5) - 2) * 0.3
                        )
                        page.mouse.move(x, y, steps=1)
                        if clamp_waits:
                            step_sleep = min(
                                0.02, self._remaining_seconds(deadline, browser)
                            )
                            if step_sleep <= 0:
                                break
                            self._sleep(step_sleep)
                        else:
                            self._sleep(0.02)
                finally:
                    page.mouse.up()

            run_challenge_action(browser, drag)
            drags += 1
            remaining_after_drag = self._remaining_seconds(deadline, browser)
            if remaining_after_drag <= 0:
                break
            post_wait_ms: float = (
                min(2500.0, remaining_after_drag * 1000.0) if clamp_waits else 2500
            )
            if post_wait_ms <= 0:
                break
            page.wait_for_timeout(post_wait_ms)
        return acceptance.observe()


_BOUNDING_BOX_TIMEOUT_MS = 1_000


def _budget_exhausted(
    remaining_ms: Callable[[], float | None] | None,
) -> bool:
    if remaining_ms is None:
        return False
    rem = remaining_ms()
    return rem is not None and rem <= 0


def _bounded_bounding_box(
    control: _SliderControl | None,
    *,
    remaining_ms: Callable[[], float | None] | None = None,
) -> Mapping[str, float] | None:
    if control is None:
        return None
    timeout_ms: int = _BOUNDING_BOX_TIMEOUT_MS
    if remaining_ms is not None:
        rem = remaining_ms()
        if rem is not None:
            timeout_ms = int(min(timeout_ms, rem))
            if timeout_ms <= 0:
                return None
    try:
        return control.bounding_box(timeout=timeout_ms)
    except TypeError:
        return control.bounding_box()


def _find_slider_geometry(
    page,
    *,
    remaining_ms: Callable[[], float | None] | None = None,
) -> tuple[Mapping[str, float], Mapping[str, float]] | None:
    if _budget_exhausted(remaining_ms):
        return None
    for frame in tuple(getattr(page, "frames", ())):
        if _budget_exhausted(remaining_ms):
            return None
        if not _is_datadome_frame(frame):
            continue
        try:
            knob = _visible(
                frame,
                (".slider", ".sliderIcon"),
                remaining_ms=remaining_ms,
            )
            if _budget_exhausted(remaining_ms):
                return None
            if knob is None:
                continue
            track = _visible(
                frame,
                (".sliderContainer", ".sliderbg"),
                remaining_ms=remaining_ms,
            )
            if _budget_exhausted(remaining_ms):
                return None
            if track is None:
                continue
            start_box = _bounded_bounding_box(knob, remaining_ms=remaining_ms)
            track_box = (
                _bounded_bounding_box(track, remaining_ms=remaining_ms)
                if start_box is not None
                else None
            )
            if (
                start_box is not None
                and track_box is not None
                and _valid_box(start_box)
                and _valid_box(track_box, minimum_width=9)
            ):
                return start_box, track_box
        except Exception:
            # DataDome can replace its frame during lookup or geometry reads.
            continue
    return None


def _is_datadome_frame(frame) -> bool:
    try:
        hostname = (urlsplit(str(getattr(frame, "url", ""))).hostname or "").lower()
    except Exception:
        return False
    return hostname == "captcha-delivery.com" or hostname.endswith(
        ".captcha-delivery.com"
    )


def _valid_box(
    box: Mapping[str, float] | None,
    *,
    minimum_width: float = 1,
) -> bool:
    return bool(
        box
        and box["width"] >= minimum_width
        and box["height"] > 0
        and box["x"] + box["width"] > 0
        and box["y"] + box["height"] > 0
    )


def _visible(
    frame,
    selectors: tuple[str, ...],
    *,
    remaining_ms: Callable[[], float | None] | None = None,
) -> _SliderControl | None:
    for selector in selectors:
        if _budget_exhausted(remaining_ms):
            return None
        locator = frame.locator(selector)
        for index in range(locator.count()):
            if _budget_exhausted(remaining_ms):
                return None
            candidate = locator.nth(index)
            if candidate.is_visible():
                return candidate
    return None
