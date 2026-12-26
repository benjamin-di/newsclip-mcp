"""Regression tests for Wave 3B cleanup, decoupling, and cookie predicates."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from newsclip.challenges import (
    ChallengeAcceptance,
    ChallengeAcceptanceSource,
    ChallengeMechanicError,
)
from newsclip.cloudflare_interstitial import CloudflareInterstitialMechanic
from newsclip.http import CurlCffiHttpClient, http_attempt_context
from newsclip.http_events import (
    HttpAttemptEvent,
    HttpAttemptOutcome,
    HttpOperationRole,
    HttpRetryReason,
    HttpRouteMode,
)
from newsclip.models import PortableCookie
from newsclip.session_cookies import (
    NYT_SESSION_COOKIE_NAME,
    cookie_domain_allowed,
    cookie_name_matches_prefixes,
    has_matching_cookie,
    has_provider_session_cookie,
    is_exact_cookie_name,
    is_nyt_session_cookie_name,
)
from newsclip.signin import _has_session_cookie

ROOT = Path(__file__).resolve().parents[1]


def _cookie(
    name: str,
    value: str = "synthetic-token",
    domain: str = ".nytimes.com",
) -> PortableCookie:
    return PortableCookie(name=name, value=value, domain=domain, path="/")


def test_nyt_cookie_predicates_require_exact_match_and_reject_nyt_s_present() -> None:
    assert NYT_SESSION_COOKIE_NAME == "nyt-s"
    assert is_exact_cookie_name("NYT-S", "nyt-s")
    assert is_nyt_session_cookie_name("nyt-s")
    assert is_nyt_session_cookie_name("NYT-S")
    assert not is_nyt_session_cookie_name("nyt-s-present")
    assert not is_nyt_session_cookie_name("nyt-s-extra")

    domains = frozenset({"nytimes.com", "nyt.com"})
    hint_only = [_cookie("nyt-s-present", "0", ".nytimes.com")]
    assert not has_provider_session_cookie(
        "nyt",
        hint_only,
        prefixes=("nyt-s",),
        allowed_domains=domains,
    )
    assert not _has_session_cookie(
        "nyt",
        hint_only,
        prefixes=("nyt-s",),
        allowed_domains=domains,
    )

    authority = [_cookie("NYT-S", "synthetic-auth", ".nytimes.com")]
    assert has_provider_session_cookie(
        "nyt",
        authority,
        prefixes=("nyt-s",),
        allowed_domains=domains,
    )
    assert _has_session_cookie(
        "nyt",
        authority,
        prefixes=("nyt-s",),
        allowed_domains=domains,
    )

    empty_authority = [{"name": "NYT-S", "value": "", "domain": ".nytimes.com"}]
    assert not has_provider_session_cookie(
        "nyt",
        empty_authority,
        allowed_domains=domains,
    )

    wrong_domain = [_cookie("NYT-S", "synthetic-auth", ".example.test")]
    assert not has_provider_session_cookie(
        "nyt",
        wrong_domain,
        allowed_domains=domains,
    )


def test_shared_cookie_predicates_cover_prefixes_domains_and_whitespace() -> None:
    assert cookie_domain_allowed(".ft.com", ("ft.com",))
    assert cookie_domain_allowed("www.ft.com", ("ft.com",))
    assert not cookie_domain_allowed("notft.com", ("ft.com",))
    assert not cookie_domain_allowed("", ("ft.com",))
    assert not cookie_domain_allowed(".", ("ft.com",))

    assert cookie_name_matches_prefixes("FTSession_s", ("ftsession",))
    assert not cookie_name_matches_prefixes("other", ("ftsession",))

    raw = [{"name": "FTSession_s", "value": "   ", "domain": ".ft.com"}]
    assert has_matching_cookie(
        raw,
        allowed_domains=("ft.com",),
        prefixes=("ftsession",),
        strip_value=False,
    )
    assert not has_provider_session_cookie(
        "ft",
        raw,
        prefixes=("ftsession",),
        allowed_domains=("ft.com",),
        strip_value=True,
    )


def test_provider_and_credential_readiness_share_single_browser_prerequisites(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import newsclip.credential_readiness as credential_readiness
    import newsclip.provider_readiness as provider_readiness

    assert (
        credential_readiness.browser_engine_available
        is provider_readiness.browser_engine_available
    )
    assert (
        credential_readiness.native_input_available
        is provider_readiness.native_input_available
    )
    assert credential_readiness.sync_playwright is provider_readiness.sync_playwright
    assert (
        provider_readiness.check_credential_readiness
        is credential_readiness.check_credential_readiness
    )
    assert (
        provider_readiness.vision_auth_available
        is credential_readiness.vision_auth_available
    )

    monkeypatch.setattr("ctypes.util.find_library", lambda name: "libXtst.so.6")
    assert provider_readiness.native_input_available() is True
    monkeypatch.setattr("ctypes.util.find_library", lambda name: None)
    assert provider_readiness.native_input_available() is False


def test_http_module_has_no_browser_runtime_imports_and_emits_http_events() -> None:
    source = (ROOT / "src/newsclip/http.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "browser_runtime" not in alias.name
        elif isinstance(node, ast.ImportFrom):
            assert "browser_runtime" not in (node.module or "")

    from newsclip.browser_runtime import events as runtime_events

    assert runtime_events.HttpAttemptEvent is HttpAttemptEvent
    assert runtime_events.HttpAttemptOutcome is HttpAttemptOutcome
    assert runtime_events.HttpOperationRole is HttpOperationRole
    assert runtime_events.HttpRetryReason is HttpRetryReason
    assert runtime_events.HttpRouteMode is HttpRouteMode

    recorded: list[tuple[HttpAttemptEvent, str | None]] = []
    flushed = []

    class _Sink:
        def try_write(
            self,
            event: HttpAttemptEvent,
            *,
            provider: str | None = None,
        ) -> bool:
            recorded.append((event, provider))
            return True

        def note_diagnostic_loss(
            self,
            category: str,
            *,
            provider: str | None = None,
        ) -> None:
            raise AssertionError(f"unexpected diagnostic loss: {category}")

        def flush_health(self) -> bool:
            flushed.append(True)
            return True

    class _FakeResponse:
        url = "https://example.test/story"
        status_code = 200
        headers: dict[str, str] = {"content-type": "text/html"}
        content = b"<html>ok</html>"
        redirect_count = 0

    class _FakeSession:
        def __init__(self) -> None:
            self.cookies = SimpleNamespace(jar=())

        def get(self, *_args: object, **_kwargs: object) -> _FakeResponse:
            return _FakeResponse()

        def close(self) -> None:
            return None

    client = CurlCffiHttpClient(trace=_Sink())
    client._new_session = lambda **_kwargs: _FakeSession()  # type: ignore[method-assign,assignment]
    with http_attempt_context(
        "ft",
        HttpOperationRole.FETCH,
        1,
        HttpRetryReason.NONE,
    ):
        fetch = client.get("https://example.test/story")
    client.close()

    assert fetch.http_status == 200
    assert len(recorded) == 1
    assert recorded[0][0].outcome is HttpAttemptOutcome.RESPONSE
    assert recorded[0][0].route_mode is HttpRouteMode.SHARED_AFFINITY
    assert recorded[0][1] == "ft"
    assert flushed == [True]


def test_cloudflare_interstitial_imports_without_patchright_installed() -> None:
    code = (
        "import importlib.abc, sys\n"
        "class _BlockPatchright(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname == 'patchright' or fullname.startswith('patchright.'):\n"
        "            raise ModuleNotFoundError(fullname)\n"
        "        return None\n"
        "sys.meta_path.insert(0, _BlockPatchright())\n"
        "import newsclip.cloudflare_interstitial as mod\n"
        "assert 'patchright' not in sys.modules\n"
        "assert mod._browser_error_types() == ()\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_cloudflare_interstitial_catches_patchright_error_when_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from patchright.sync_api import Error as PatchrightError

    class _Clock:
        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            return self.now

    class _Element:
        def __init__(self) -> None:
            self.disposed = False

        def is_visible(self) -> bool:
            return True

        def is_enabled(self) -> bool:
            return True

        def is_checked(self) -> bool:
            return False

        def click(self, *, timeout: int) -> None:
            raise PatchrightError("synthetic timeout after click")

        def dispose(self) -> None:
            self.disposed = True
            raise PatchrightError("synthetic dispose error")

    class _Frame:
        url = (
            "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile"
        )

        def __init__(self, element: _Element) -> None:
            self._element = element

        def is_detached(self) -> bool:
            return False

        def locator(self, _selector: str) -> SimpleNamespace:
            return SimpleNamespace(element_handles=lambda: [self._element])

    class _Browser:
        def __init__(self, frame: _Frame) -> None:
            self.page = SimpleNamespace(
                frames=(frame,),
                wait_for_timeout=lambda _ms: None,
            )

        def dispatch_challenge_action(self, dispatch: object) -> object:
            assert callable(dispatch)
            return dispatch()

    class _Probe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False,
                source=ChallengeAcceptanceSource.NONE,
            )

    element = _Element()
    browser = _Browser(_Frame(element))
    mechanic = CloudflareInterstitialMechanic(wall_budget_seconds=5, clock=_Clock())
    monkeypatch.setattr(mechanic, "has_actionable_surface", lambda _browser: True)

    with pytest.raises(ChallengeMechanicError, match="did not complete"):
        mechanic.solve(browser, _Probe())  # type: ignore[arg-type]
    assert element.disposed is True


def test_legacy_deploy_retired_and_release_runbook_anchors_preserved() -> None:
    assert not (ROOT / "deploy").exists()
    assert not (ROOT / "scripts/smoke_image.sh").exists()

    if (ROOT / "private").is_dir():
        runbook = (ROOT / "private/docs/RELEASE-RUNBOOK.md").read_text(encoding="utf-8")
        for heading in (
            "### Session-format compatibility",
            "### Recovery-state compatibility",
            "### Keeper-outcome compatibility",
            "### Public-route watchdog rollback",
        ):
            assert heading in runbook
        assert "deploy/Dockerfile" not in runbook
        assert "requirements.runtime.txt" not in runbook
        assert "scripts/smoke_image.sh" not in runbook
