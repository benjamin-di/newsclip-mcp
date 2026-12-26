"""Application compatibility over shared challenge mechanics."""

from __future__ import annotations

from typing import Any

from signin_window.automation.challenges import ChallengeDetection
from signin_window.automation.detection import DETECTION_SCRIPT as DETECTION_SCRIPT
from signin_window.automation.detection import (
    ChallengeDetectionError as ChallengeDetectionError,
)
from signin_window.automation.detection import (
    detect_challenge as _detect_challenge,
)
from signin_window.automation.detection import (
    detect_challenge_for_reads as _detect_challenge_for_reads,
)

_DEFAULT_DETECTION_BOUNDING_BOX_TIMEOUT_MS = 1_000


def _require_detection_budget(browser: object) -> float | None:
    from .challenge_resolver import remaining_challenge_budget

    remaining = remaining_challenge_budget(browser)
    if remaining is not None and remaining <= 0:
        raise TimeoutError("challenge detection budget exhausted")
    return remaining


class _BoundedDetectionLocator:
    def __init__(self, locator: Any, browser: object) -> None:
        self._locator = locator
        self._browser = browser

    def count(self, *args: Any, **kwargs: Any) -> Any:
        _require_detection_budget(self._browser)
        return self._locator.count(*args, **kwargs)

    def is_visible(self, *args: Any, **kwargs: Any) -> Any:
        _require_detection_budget(self._browser)
        return self._locator.is_visible(*args, **kwargs)

    def nth(self, index: int) -> Any:
        return _BoundedDetectionLocator(self._locator.nth(index), self._browser)

    def bounding_box(self, *args: Any, **kwargs: Any) -> Any:
        remaining = _require_detection_budget(self._browser)
        if remaining is None:
            return self._locator.bounding_box(*args, **kwargs)
        default_ms = kwargs.get("timeout", _DEFAULT_DETECTION_BOUNDING_BOX_TIMEOUT_MS)
        timeout_ms = int(min(float(default_ms), remaining * 1000.0))
        if timeout_ms <= 0:
            raise TimeoutError("challenge detection budget exhausted")
        bounded_kwargs = dict(kwargs)
        bounded_kwargs["timeout"] = timeout_ms
        try:
            return self._locator.bounding_box(*args, **bounded_kwargs)
        except TypeError:
            if "timeout" in kwargs:
                raise
            return self._locator.bounding_box(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._locator, name)


class _BoundedDetectionPage:
    def __init__(self, page: Any, browser: object) -> None:
        self._page = page
        self._browser = browser

    def evaluate(self, *args: Any, **kwargs: Any) -> Any:
        _require_detection_budget(self._browser)
        return self._page.evaluate(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._page, name)


class _BoundedDetectionLocatorPage(_BoundedDetectionPage):
    def locator(self, *args: Any, **kwargs: Any) -> Any:
        _require_detection_budget(self._browser)
        return _BoundedDetectionLocator(
            self._page.locator(*args, **kwargs),
            self._browser,
        )


class _BoundedDetectionBrowser:
    def __init__(self, browser: object) -> None:
        self._browser = browser

    def evaluate(self, *args: Any, **kwargs: Any) -> Any:
        _require_detection_budget(self._browser)
        return self._browser.evaluate(*args, **kwargs)  # type: ignore[attr-defined]

    @property
    def page(self) -> Any:
        page = self._browser.page  # type: ignore[attr-defined]
        if page is None:
            return None
        if callable(getattr(page, "locator", None)):
            return _BoundedDetectionLocatorPage(page, self._browser)
        return _BoundedDetectionPage(page, self._browser)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._browser, name)


def _bounded_detection_browser(browser: object) -> object:
    from .challenge_resolver import remaining_challenge_budget

    if remaining_challenge_budget(browser) is None:
        return browser
    return _BoundedDetectionBrowser(browser)


def detect_challenge(browser: object) -> ChallengeDetection:
    return _detect_challenge(_bounded_detection_browser(browser))


def detect_challenge_for_reads(browser: object) -> ChallengeDetection:
    return _detect_challenge_for_reads(_bounded_detection_browser(browser))
