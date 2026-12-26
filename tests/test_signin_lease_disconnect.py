"""Fail-first regression tests for profile-leased human_signin."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from newsclip.browser_runtime.leases import LeaseBusyError, LeaseManager
from newsclip.connection_controls import ConnectionControls
from newsclip.provider_config import load_provider_spec
from newsclip.providers.nyt import NYTProvider
from newsclip.sessions import SessionStore
from newsclip.signin import human_signin


def _profile_lease_is_busy(locks_root: Path, profile: Path) -> bool:
    """Probe the real OS flock from a worker thread to test cross-thread contention."""

    def _probe() -> bool:
        manager = LeaseManager(locks_root)
        try:
            with manager.profile(profile, timeout_seconds=0.05):
                return False
        except LeaseBusyError:
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_probe).result()


def _make_nyt_signin_fakes(tmp_path: Path, monkeypatch):
    import patchright.sync_api as patchright_sync
    import signin_window.automation.profiles as sw_profiles
    import signin_window.automation.runtime as sw_runtime

    state_home = tmp_path / "state"
    monkeypatch.setenv("NEWSCLIP_STATE_HOME", str(state_home))
    user_root = state_home / "users" / "alice"
    controls = ConnectionControls(user_root)
    revision = controls.begin("nyt", "default")

    fixture_html = (
        Path(__file__).parent / "fixtures" / "nyt" / "verification_full.html"
    ).read_text(encoding="utf-8")
    verification_url = (
        "https://www.nytimes.com/2026/07/17/business/fixture-lenders-raise-capital.html"
    )
    provider = NYTProvider(verification_url=verification_url)
    spec = load_provider_spec("nyt")
    future = (datetime.now(UTC) + timedelta(days=30)).timestamp()

    class FakeRequest:
        def is_navigation_request(self) -> bool:
            return True

    class FakeResponse:
        def __init__(self, url: str, status: int, frame: object) -> None:
            self.url = url
            self.status = status
            self.frame = frame
            self.headers = {"content-type": "text/html; charset=utf-8"}
            self.request = FakeRequest()

    class FakePage:
        def __init__(self) -> None:
            self.main_frame = object()
            self.url = "about:blank"
            self._handlers: dict[str, list] = {}
            self.cookie_jar: list[dict[str, object]] = [
                {
                    "name": "NYT-S",
                    "value": "fixture-subscriber-token",
                    "domain": ".nytimes.com",
                    "path": "/",
                    "expires": future,
                }
            ]

        def on(self, event: str, handler) -> None:
            self._handlers.setdefault(event, []).append(handler)

        def emit_response(self, url: str, status: int = 200) -> None:
            resp = FakeResponse(url, status, self.main_frame)
            for handler in self._handlers.get("response", []):
                handler(resp)

        def goto(self, url: str, **_kwargs) -> None:
            self.url = url
            self.emit_response(url, 200)

        def content(self) -> str:
            return fixture_html

        def evaluate(self, expr: str, *_args):
            if expr == "navigator.userAgent":
                return "FixtureUA/1.0"
            return self.content()

        def is_closed(self) -> bool:
            return False

        def wait_for_timeout(self, _ms: int) -> None:
            self.url = "https://www.nytimes.com/"
            self.emit_response(self.url, 200)

    class FakeContext:
        def __init__(self, page: FakePage) -> None:
            self.pages = [page]

        def route(self, _pattern, _handler) -> None:
            pass

        def cookies(self):
            return list(self.pages[0].cookie_jar)

        def close(self) -> None:
            pass

    class FakeWindow:
        def __init__(self) -> None:
            self.params = {
                "user": "alice",
                "provider": "nyt",
                "account_key": "default",
                "connection_revision": revision,
            }
            self.cancelled = threading.Event()
            self.deadline = time.monotonic() + 30
            self.finished: list[str] = []

        def env(self) -> dict[str, str]:
            return {}

        def waiting(self, _host: str) -> None:
            pass

        def at(self, _host: str) -> None:
            pass

        def saving(self) -> None:
            pass

        def finish(self, status: str) -> None:
            self.finished.append(status)

    class FakeRegistry:
        def get(self, _key: str):
            return provider

    monkeypatch.setattr(sw_profiles.OwnedBrowserProcess, "capture", lambda _p: None)
    monkeypatch.setattr("signin_window.browser.harden_sync", lambda _c: None)
    return (
        user_root,
        controls,
        revision,
        provider,
        spec,
        FakePage,
        FakeContext,
        FakeWindow,
        FakeRegistry,
        patchright_sync,
        sw_runtime,
    )


def test_human_signin_holds_profile_lease_during_browser_and_releases_before_promote(
    tmp_path: Path, monkeypatch
) -> None:
    """Profile lease must guard Chromium + shutdown and release before promote."""
    (
        user_root,
        _controls,
        _revision,
        provider,
        spec,
        FakePage,
        FakeContext,
        FakeWindow,
        FakeRegistry,
        patchright_sync,
        sw_runtime,
    ) = _make_nyt_signin_fakes(tmp_path, monkeypatch)

    locks_root = user_root / "locks"
    store = SessionStore(
        user_root,
        recipes={"nyt": provider.login_recipe},
        http=None,
        lease_manager=LeaseManager(locks_root),
    )

    events: list[str] = []
    launched_profiles: list[Path] = []
    lease_busy_at_launch: list[bool] = []
    lease_busy_at_close: list[bool] = []
    lease_busy_at_promote: list[bool] = []

    orig_current_generation = store.current_generation
    orig_promote = store.promote_browser_session

    def spy_current_generation(provider_key: str, account_key: str = "default"):
        events.append("current_generation")
        assert not launched_profiles
        return orig_current_generation(provider_key, account_key)

    def spy_promote(artifact, proof, *, expected_generation, connection_revision=None):
        events.append("promote")
        assert launched_profiles
        lease_busy_at_promote.append(
            _profile_lease_is_busy(locks_root, launched_profiles[0])
        )
        return orig_promote(
            artifact,
            proof,
            expected_generation=expected_generation,
            connection_revision=connection_revision,
        )

    monkeypatch.setattr(store, "current_generation", spy_current_generation)
    monkeypatch.setattr(store, "promote_browser_session", spy_promote)

    page = FakePage()

    class FakeChromium:
        def launch_persistent_context(self, profile, *_args, **_kwargs):
            profile_path = Path(profile)
            launched_profiles.append(profile_path)
            events.append("launch")
            lease_busy_at_launch.append(
                _profile_lease_is_busy(locks_root, profile_path)
            )
            return FakeContext(page)

    class FakePlaywright:
        chromium = FakeChromium()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def spy_close_owned_browser(*_args, **_kwargs):
        events.append("close_browser")
        assert launched_profiles
        lease_busy_at_close.append(
            _profile_lease_is_busy(locks_root, launched_profiles[0])
        )

    class FakeService:
        _sessions = store

        def close(self) -> None:
            pass

    monkeypatch.setattr(patchright_sync, "sync_playwright", lambda: FakePlaywright())
    monkeypatch.setattr(sw_runtime, "close_owned_browser", spy_close_owned_browser)

    window = FakeWindow()
    human_signin(
        window,
        registry=FakeRegistry(),
        spec_loader=lambda _k: spec,
        service_factory=lambda **_k: FakeService(),
    )

    assert window.finished == ["connected"]
    assert events == ["current_generation", "launch", "close_browser", "promote"]
    # Profile lease MUST be held during Chromium launch and browser shutdown,
    # blocking concurrent disconnect/rmtree on the same lock root.
    assert lease_busy_at_launch == [True]
    assert lease_busy_at_close == [True]
    # Profile lease MUST be released before promote_browser_session so
    # SESSION_GENERATION (10) is never acquired under DURABLE_PROFILE (30).
    assert lease_busy_at_promote == [False]
    # And the lease must remain released after human_signin returns.
    assert not _profile_lease_is_busy(locks_root, launched_profiles[0])


def test_human_signin_aborts_before_chromium_launch_when_revision_becomes_stale(
    tmp_path: Path, monkeypatch
) -> None:
    """Stale control revision detected under profile lease must abort before launch."""
    (
        user_root,
        controls,
        revision,
        provider,
        spec,
        _FakePage,
        _FakeContext,
        FakeWindow,
        FakeRegistry,
        patchright_sync,
        sw_runtime,
    ) = _make_nyt_signin_fakes(tmp_path, monkeypatch)

    locks_root = user_root / "locks"
    store = SessionStore(
        user_root,
        recipes={"nyt": provider.login_recipe},
        http=None,
        lease_manager=LeaseManager(locks_root),
    )

    launched = False

    class FakeChromium:
        def launch_persistent_context(self, *_args, **_kwargs):
            nonlocal launched
            launched = True
            raise AssertionError("Chromium must not launch for a stale revision")

    class FakePlaywright:
        chromium = FakeChromium()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeService:
        _sessions = store

        def close(self) -> None:
            pass

    def service_factory(**_kwargs):
        # Simulate a concurrent disconnect landing after the initial check
        # and before Chromium launches.
        controls.suspend("nyt", expected_revision=revision)
        return FakeService()

    monkeypatch.setattr(patchright_sync, "sync_playwright", lambda: FakePlaywright())
    monkeypatch.setattr(sw_runtime, "close_owned_browser", lambda *a, **k: None)

    window = FakeWindow()
    with pytest.raises(ValueError, match="replaced or disconnected"):
        human_signin(
            window,
            registry=FakeRegistry(),
            spec_loader=lambda _k: spec,
            service_factory=service_factory,
        )

    assert not launched
    profiles_dir = user_root / "browser-profiles" / "nyt"
    assert not profiles_dir.exists() or list(profiles_dir.iterdir()) == []


def test_human_signin_abort_cleanup_respects_active_profile_lease(
    tmp_path: Path, monkeypatch
) -> None:
    """Abort cleanup removes an unheld candidate profile, never a leased one."""
    (
        user_root,
        _controls,
        _revision,
        provider,
        spec,
        _FakePage,
        _FakeContext,
        FakeWindow,
        FakeRegistry,
        patchright_sync,
        sw_runtime,
    ) = _make_nyt_signin_fakes(tmp_path, monkeypatch)

    locks_root = user_root / "locks"
    store = SessionStore(
        user_root,
        recipes={"nyt": provider.login_recipe},
        http=None,
        lease_manager=LeaseManager(locks_root),
    )

    created_profiles: list[Path] = []
    hold_release = threading.Event()
    hold_acquired = threading.Event()
    holder_thread: threading.Thread | None = None

    class FakeChromium:
        def launch_persistent_context(self, profile, *_args, **_kwargs):
            profile_path = Path(profile)
            created_profiles.append(profile_path)
            (profile_path / "marker.txt").write_text("active", encoding="utf-8")
            raise RuntimeError("simulated browser crash")

    class FakePlaywright:
        chromium = FakeChromium()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeService:
        _sessions = store

        def close(self) -> None:
            nonlocal holder_thread
            # Right after the profile lease exits on abort and before finally
            # cleanup runs, simulate another holder acquiring the profile lease.
            assert created_profiles
            target = created_profiles[0]

            def _hold():
                with LeaseManager(locks_root).profile(target, timeout_seconds=2):
                    hold_acquired.set()
                    hold_release.wait(timeout=5)

            holder_thread = threading.Thread(target=_hold, daemon=True)
            holder_thread.start()
            assert hold_acquired.wait(timeout=2)

    monkeypatch.setattr(patchright_sync, "sync_playwright", lambda: FakePlaywright())
    monkeypatch.setattr(sw_runtime, "close_owned_browser", lambda *a, **k: None)

    window = FakeWindow()
    try:
        with pytest.raises(RuntimeError, match="simulated browser crash"):
            human_signin(
                window,
                registry=FakeRegistry(),
                spec_loader=lambda _k: spec,
                service_factory=lambda **_k: FakeService(),
            )
        # Because another lease holder owned the profile during cleanup,
        # human_signin must NOT have deleted it.
        assert created_profiles[0].exists()
        assert (created_profiles[0] / "marker.txt").read_text(encoding="utf-8") == (
            "active"
        )
    finally:
        hold_release.set()
        if holder_thread is not None:
            holder_thread.join(timeout=2)
