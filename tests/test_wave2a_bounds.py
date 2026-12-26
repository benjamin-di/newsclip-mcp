"""Wave 2 Slice 2A bounds, deadline coordination, trace attribution, and lifespans."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from newsclip import service as service_module
from newsclip.browser_runtime.events import AttemptPurpose, RuntimeTrace
from newsclip.browser_runtime.runtime import PatchrightMintContext
from newsclip.challenge_resolver import (
    ChallengeBlockReason,
    ChallengeResolutionStatus,
    ChallengeResolver,
    challenge_deadline,
    remaining_challenge_budget,
)
from newsclip.challenges import (
    ChallengeAcceptance,
    ChallengeAcceptanceSource,
    ChallengeDetection,
    ChallengeMode,
    ChallengeState,
    ChallengeVendor,
)
from newsclip.cloudflare_interstitial import CloudflareInterstitialMechanic
from newsclip.errors import ProviderDefenseError, ProviderTransportError
from newsclip.models import (
    ProviderCapabilities,
    ProviderSearchPage,
    RateBudget,
    RawFetch,
    SearchFilters,
    SearchResult,
)
from newsclip.perimeterx import PerimeterXHoldMechanic
from newsclip.providers.registry import ProviderRegistry
from newsclip.service import FederatedSearchPager, NewsclipService

NOW = datetime(2026, 7, 17, tzinfo=UTC)


class _DummyHttp:
    def __init__(self) -> None:
        self.closed = 0

    def get(self, url: str, *, session=None, timeout: float = 40) -> RawFetch:
        return RawFetch(
            requested_url=url,
            final_url=url,
            http_status=200,
            retrieved_at=NOW,
            raw_html=b"<html><body>ok</body></html>",
        )

    def close(self) -> None:
        self.closed += 1


class _DummyBrowser:
    def __init__(self) -> None:
        self.closed = 0

    def close(self) -> None:
        self.closed += 1


class _DummyExtractor:
    name = "dummy"
    version = "0"

    def extract(self, html: bytes, url: str) -> Any:
        raise NotImplementedError


class _ConcurrencySearchProvider:
    login_recipe = None
    assessment_policy_version = "fixture-v1"
    extraction_scope: tuple[str, ...] | None = None

    def __init__(
        self,
        key: str,
        *,
        on_fetch: Any,
    ) -> None:
        self.key = key
        self.name = f"Provider {key}"
        self.capabilities = ProviderCapabilities(session_kind="none")
        self._on_fetch = on_fetch

    def rate_budget(self) -> RateBudget:
        return RateBudget(requests_per_second=1000, burst=1000)

    def owns_url(self, url: str) -> bool:
        return url.startswith(f"https://{self.key}.test/")

    def search_page(
        self,
        http: Any,
        session: Any,
        query: str,
        filters: SearchFilters,
        *,
        next_url: str | None = None,
        metadata_fetch_budget: int | None = None,
    ) -> ProviderSearchPage:
        self._on_fetch(self.key)
        return ProviderSearchPage(
            results=(
                SearchResult(
                    provider=self.key,
                    url=f"https://{self.key}.test/story/1",
                    headline=f"Headline {self.key}",
                    published=NOW,
                ),
            ),
            next_url=None,
        )


def test_federated_search_uses_bounded_shared_pool_and_preserves_single_flight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent pagers share a bounded pool and never duplicate timed-out work."""

    bounded_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="test-search")
    monkeypatch.setattr(service_module, "_FEDERATED_SEARCH_EXECUTOR", bounded_pool)
    try:
        active = 0
        peak = 0
        guard = threading.Lock()
        release = threading.Event()
        calls_by_provider: dict[str, int] = {}

        def on_fetch(key: str) -> None:
            nonlocal active, peak
            with guard:
                active += 1
                peak = max(peak, active)
                calls_by_provider[key] = calls_by_provider.get(key, 0) + 1
            try:
                release.wait(timeout=2.0)
            finally:
                with guard:
                    active -= 1

        providers = tuple(
            _ConcurrencySearchProvider(f"src{i}", on_fetch=on_fetch) for i in range(4)
        )
        svc = NewsclipService(
            ProviderRegistry(providers),
            _DummyHttp(),
            _DummyExtractor(),
        )
        pager = svc.search_pager("markets", SearchFilters(limit=10))
        monkeypatch.setattr(FederatedSearchPager, "_BATCH_DEADLINE_SECONDS", 0.05)

        # First batch times out with all 4 providers in flight on the 2-worker pool.
        with pytest.raises(ProviderTransportError):
            pager.next_batch(10)

        # Release work and run second batch: single-flight must await existing
        # futures without submitting duplicate concurrent requests.
        release.set()
        monkeypatch.setattr(FederatedSearchPager, "_BATCH_DEADLINE_SECONDS", 5.0)
        response = pager.next_batch(10)

        assert peak <= 2
        assert len(response.results) == 4
        assert all(count == 1 for count in calls_by_provider.values())
    finally:
        bounded_pool.shutdown(wait=True)


def test_connections_live_checks_run_on_bounded_pool_and_close_cleanly(
    tmp_path: Path,
) -> None:
    """Connections.start_check uses a bounded pool and close() is idempotent."""

    pytest.importorskip("signin_window")
    pytest.importorskip("starlette")
    from signin_window.oidc import OIDCConfig

    from newsclip.connections import Connections, ConnectionsConfig

    users_path = tmp_path / "users.json"
    users_path.write_text('{"users": []}', encoding="utf-8")
    config = ConnectionsConfig(
        oidc=OIDCConfig(
            issuer="https://id.example.test",
            client_id="newsclip-test",
            public_url="https://newsclip.example.test",
            state_dir=tmp_path / "oidc-state",
            cookie_name="__Host-newsclip-connections",
            required_group="readers",
            claim_names=("preferred_username",),
        ),
        claim="preferred_username",
        bindings={},
    )
    portal = Connections(config, users_path)

    active = 0
    peak = 0
    guard = threading.Lock()
    thread_names: set[str] = set()
    started = threading.Event()
    release = threading.Event()

    class _FakeService:
        def __init__(self) -> None:
            self._registry = SimpleNamespace(
                get=lambda provider: SimpleNamespace(
                    key=provider, login_recipe=object()
                )
            )

        def session_checkpoint(self, provider: str) -> None:
            nonlocal active, peak
            with guard:
                active += 1
                peak = max(peak, active)
                thread_names.add(threading.current_thread().name)
                if active >= 1:
                    started.set()
            try:
                release.wait(timeout=2.0)
            finally:
                with guard:
                    active -= 1

    fake_service = _FakeService()
    portal.adapters["alice"] = SimpleNamespace(_service_ready=lambda: fake_service)
    portal.controls["alice"] = SimpleNamespace(
        status=lambda provider: {"phase": 0, "revision": f"rev-{provider}"}
    )

    try:
        for idx in range(6):
            assert portal.start_check("alice", f"pub{idx}") is True
        assert started.wait(timeout=2.0)
        time.sleep(0.05)
        release.set()
        portal.wait_checks(timeout=5.0)

        assert peak <= 4
        assert thread_names
        assert all(name.startswith("newsclip-check") for name in thread_names)
        for idx in range(6):
            record = portal._current_check("alice", f"pub{idx}", f"rev-pub{idx}")
            assert record is not None
            assert record["state"] == "passed"
    finally:
        portal.close()
        portal.close()  # idempotent

    # After close(), new checks are refused BEFORE resolving adapters.
    ready_calls = 0

    def fail_if_called():
        nonlocal ready_calls
        ready_calls += 1
        raise AssertionError("adapter._service_ready() must not run after close()")

    portal.adapters["alice"] = SimpleNamespace(_service_ready=fail_if_called)
    assert portal.start_check("alice", "pub_after_close") is False
    assert ready_calls == 0


def test_challenge_resolver_refuses_mechanic_when_budget_below_minimum_viable() -> None:
    """ChallengeResolver refuses mechanic when remaining time is too small."""

    now = [100.0]
    clock = lambda: now[0]  # noqa: E731

    class _FakePage:
        url = "https://publisher.test/story"

    browser = PatchrightMintContext(context=None, page=_FakePage())
    solve_calls = 0

    class _SpyMechanic:
        vendor = ChallengeVendor.CLOUDFLARE_INTERSTITIAL

        def solve(self, raw_browser: object, acceptance: Any) -> ChallengeAcceptance:
            nonlocal solve_calls
            solve_calls += 1
            return acceptance.observe()

    resolver = ChallengeResolver(
        {ChallengeVendor.CLOUDFLARE_INTERSTITIAL: _SpyMechanic()},
        detector=lambda _b: ChallengeDetection(
            vendor=ChallengeVendor.CLOUDFLARE_INTERSTITIAL,
            state=ChallengeState.INTERACTIVE,
        ),
        min_viable_seconds=1.0,
    )

    # Only 0.4s remaining on the browser operation deadline (< 1.0s minimum viable).
    with browser.operation_deadline(100.4, clock=clock):
        resolution = resolver.resolve(browser, ChallengeMode.AUTO)

    assert resolution.status is ChallengeResolutionStatus.BLOCKED
    assert resolution.reason is ChallengeBlockReason.MECHANIC_FAILED
    assert solve_calls == 0


def test_mechanics_cap_wall_budget_to_remaining_deadline() -> None:
    """Both mechanics honor the remaining browser/challenge deadline."""

    class _Clock:
        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            return self.now

    class _Page:
        def __init__(self, clock: _Clock) -> None:
            self._clock = clock
            self.waits: list[float] = []
            self.frames: tuple[Any, ...] = ()

        def wait_for_timeout(self, ms: float) -> None:
            self.waits.append(ms)
            self._clock.now += ms / 1000.0

        def locator(self, _selector: str) -> Any:
            return SimpleNamespace(count=lambda: 0)

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    # CloudflareInterstitialMechanic capped from 15s down to 0.5s.
    cf_clock = _Clock()
    cf_browser = PatchrightMintContext(context=None, page=_Page(cf_clock))
    with cf_browser.operation_deadline(0.5, clock=cf_clock):
        cf_result = CloudflareInterstitialMechanic(
            wall_budget_seconds=15.0,
            poll_seconds=0.25,
            clock=cf_clock,
        ).solve(cf_browser, _NeverProbe())
    assert cf_result.accepted is False
    assert cf_clock.now == pytest.approx(0.5)

    # PerimeterXHoldMechanic capped from 45s down to 0.4s via challenge_deadline.
    px_clock = _Clock()
    px_browser = PatchrightMintContext(context=None, page=_Page(px_clock))
    with challenge_deadline(0.4, clock=px_clock):
        px_result = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            clock=px_clock,
            sleep=lambda s: setattr(px_clock, "now", px_clock.now + s),
        ).solve(px_browser, _NeverProbe())
    assert px_result.accepted is False
    assert px_clock.now == pytest.approx(0.4)


def test_service_context_manager_closes_transports() -> None:
    """NewsclipService.__exit__ closes transports cleanly without MCP extras."""

    http = _DummyHttp()
    browser = _DummyBrowser()
    service = NewsclipService(
        ProviderRegistry(()),
        http,
        _DummyExtractor(),
        browser_retriever=browser,
    )
    with service as entered:
        assert entered is service
    assert http.closed == 1
    assert browser.closed == 1


def test_mcp_lifespan_and_new_fastmcp_on_close() -> None:
    """NewsclipMcp.close and FastMCP lifespan hooks clean up services cleanly."""

    pytest.importorskip("anyio")
    pytest.importorskip("fastmcp")
    pytest.importorskip("mcp")
    pytest.importorskip("starlette")
    from starlette.testclient import TestClient

    from newsclip.mcp_server import NewsclipMcp, build_http_app, new_fastmcp

    # NewsclipMcp.close() on an uninitialized adapter never calls factory.
    factory_calls = 0

    def never_called_factory() -> NewsclipService:
        nonlocal factory_calls
        factory_calls += 1
        raise AssertionError("factory must not be called during close()")

    uninitialized = NewsclipMcp(never_called_factory)
    uninitialized.close()
    uninitialized.close()
    assert factory_calls == 0

    # FastMCP lifespan via build_http_app automatically closes the initialized service.
    created_https: list[_DummyHttp] = []

    def http_service_factory() -> NewsclipService:
        client = _DummyHttp()
        created_https.append(client)
        return NewsclipService(
            ProviderRegistry(()),
            client,
            _DummyExtractor(),
        )

    app = build_http_app(
        service_factory=http_service_factory,
        bearer_token="test-secret-token",
    )
    assert len(created_https) == 1
    assert created_https[0].closed == 0
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
    assert created_https[0].closed == 1

    # Direct new_fastmcp(..., on_close=...) invokes on_close on lifespan exit.
    closed_hooks: list[str] = []
    server = new_fastmcp(
        "test-lifespan",
        instructions="test",
        on_close=lambda: closed_hooks.append("closed"),
    )
    with TestClient(server.http_app(stateless_http=True, json_response=True)):
        assert closed_hooks == []
    assert closed_hooks == ["closed"]


def test_runtime_passes_attempt_id_on_active_attempt_trace_writes(
    tmp_path: Path,
) -> None:
    """Active-attempt artifact writes in PatchrightMintContext include attempt_id."""

    trace = RuntimeTrace(tmp_path / "trace", run_id="run-wave2a-test")
    captured_calls: list[tuple[str, str | None]] = []
    original_write_screenshot = trace.try_write_unique_screenshot

    def spy_write_screenshot(
        label: str,
        screenshot: bytes,
        *,
        provider: str | None = None,
        attempt_id: str | None = None,
        terminal: bool = False,
    ) -> Path | None:
        captured_calls.append((label, attempt_id))
        return original_write_screenshot(
            label,
            screenshot,
            provider=provider,
            attempt_id=attempt_id,
            terminal=terminal,
        )

    trace.try_write_unique_screenshot = spy_write_screenshot  # type: ignore[method-assign]

    class _FakePage:
        url = "https://publisher.test/login"

        def screenshot(self, *, full_page: bool = False, timeout: int = 2000) -> bytes:
            return b"\x89PNG\r\n\x1a\n"

    browser = PatchrightMintContext(context=None, page=_FakePage(), trace=trace)
    with browser.attempt("demo", AttemptPurpose.RETRIEVE) as active:
        assert active._attempt is not None
        expected_attempt_id = active._attempt.attempt_id
        active.retain_failed_hcaptcha_round_images(
            round_index=1,
            before=b"\x89PNG\r\n\x1a\nbefore",
            after=b"\x89PNG\r\n\x1a\nafter",
        )
        active.capture_diagnostic_screenshot("check-shot")

    assert captured_calls == [
        ("hcaptcha-1-before", expected_attempt_id),
        ("hcaptcha-1-after", expected_attempt_id),
        ("check-shot", expected_attempt_id),
    ]


def test_browser_retrieval_propagates_operation_deadline_to_challenge_resolver(
    tmp_path: Path,
) -> None:
    """Production retrieval path passes operation budget into challenge resolution."""

    from newsclip.browser_retrieval import PatchrightBrowserRetriever
    from newsclip.browser_runtime import LeaseManager
    from newsclip.provider_config import BrowserRetrievalSpec

    now = [0.0]
    clock = lambda: now[0]  # noqa: E731
    observed_remaining: list[float | None] = []
    solve_calls = 0

    class _SpyMechanic:
        vendor = ChallengeVendor.CLOUDFLARE_INTERSTITIAL

        def solve(self, raw_browser: object, acceptance: Any) -> ChallengeAcceptance:
            nonlocal solve_calls
            solve_calls += 1
            now[0] += 2.0
            return acceptance.observe()

    class _ObservedResolver(ChallengeResolver):
        def resolve(self, browser, mode, *, acceptance=None, acceptance_vendor=None):
            observed_remaining.append(remaining_challenge_budget(browser))
            return super().resolve(
                browser,
                mode,
                acceptance=acceptance,
                acceptance_vendor=acceptance_vendor,
            )

    resolver = _ObservedResolver(
        {ChallengeVendor.CLOUDFLARE_INTERSTITIAL: _SpyMechanic()},
        detector=lambda _b: ChallengeDetection(
            vendor=ChallengeVendor.CLOUDFLARE_INTERSTITIAL,
            state=ChallengeState.INTERACTIVE,
        ),
        min_viable_seconds=1.0,
    )

    class _Resp:
        status = 200

    class _Page:
        url = "https://browser.test/story/1"

        def goto(self, url: str, *, wait_until: str, timeout: float):
            # Consume 99.6s of the 100s ceiling, leaving only 0.4s for challenge.
            now[0] += 99.6
            self.url = url
            return _Resp()

        def content(self) -> str:
            return "<html><body>body</body></html>"

        def wait_for_timeout(self, ms: float) -> None:
            now[0] += ms / 1000.0

    class _Ctx:
        def new_page(self) -> _Page:
            return _Page()

        def close(self) -> None:
            pass

    retriever = PatchrightBrowserRetriever(
        context_factory=lambda **_opts: _Ctx(),
        profile_resolver=lambda provider, account: tmp_path / provider / account,
        lease_manager=LeaseManager(tmp_path / "leases"),
        policies={"browserish": BrowserRetrievalSpec()},
        challenge_resolvers={"browserish": resolver},
        challenge_mode=ChallengeMode.AUTO,
        clock=lambda: NOW,
        monotonic_clock=clock,
    )
    try:
        with pytest.raises(ProviderDefenseError):
            retriever.for_provider("browserish").get(
                "https://browser.test/story/1",
            )
    finally:
        retriever.close()

    assert len(observed_remaining) == 1
    assert observed_remaining[0] == pytest.approx(0.4)
    assert solve_calls == 0


def test_expired_search_many_cancels_queued_work_before_service_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Queued timed-out search_many calls never invoke providers after close."""

    blocker_started = threading.Event()
    release_blocker = threading.Event()
    provider_calls_after_close = 0
    total_provider_calls = 0
    guard = threading.Lock()

    bounded_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="test-search")
    monkeypatch.setattr(
        service_module, "_federated_search_executor", lambda: bounded_pool
    )
    monkeypatch.setattr(FederatedSearchPager, "_BATCH_DEADLINE_SECONDS", 0.05)

    class _GuardedHttp(_DummyHttp):
        pass

    http = _GuardedHttp()

    class _CountingProvider:
        key = "p1"
        capabilities = ProviderCapabilities(
            session_kind="none",
            retrieval_transport="http",
            search_transport="http",
            requires_session_for_search=False,
        )

        def rate_budget(self) -> RateBudget:
            return RateBudget(requests_per_second=100.0, burst=100)

        def owns_url(self, url: str) -> bool:
            return url.startswith("https://p1.example/")

        def search_page(
            self,
            _http: Any,
            _session: Any,
            _query: str,
            _filters: SearchFilters,
            *,
            next_url: str | None = None,
            metadata_fetch_budget: int | None = None,
        ) -> ProviderSearchPage:
            nonlocal total_provider_calls, provider_calls_after_close
            with guard:
                total_provider_calls += 1
                if http.closed > 0:
                    provider_calls_after_close += 1
            return ProviderSearchPage(results=(), next_url=None)

    service = NewsclipService(
        ProviderRegistry([_CountingProvider()]),
        http,
        _DummyExtractor(),
    )
    try:
        # Occupy the sole worker slot so subsequent search_many calls stay queued.
        def occupy_worker() -> None:
            blocker_started.set()
            release_blocker.wait(timeout=5.0)

        blocker = bounded_pool.submit(occupy_worker)
        assert blocker_started.wait(timeout=2.0)

        for _ in range(3):
            with pytest.raises(ProviderTransportError):
                service.search_many("market update", SearchFilters(limit=5))

        service.close()
        assert http.closed == 1
        release_blocker.set()
        blocker.result(timeout=2.0)
    finally:
        release_blocker.set()
        bounded_pool.shutdown(wait=True)

    assert total_provider_calls == 0
    assert provider_calls_after_close == 0


def test_standalone_shutdown_drains_checks_and_rolls_back_startup_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Standalone drains checks before close and rolls back startup failures."""

    pytest.importorskip("signin_window")
    pytest.importorskip("fastmcp")
    pytest.importorskip("starlette")
    from oidc_provider import Provider
    from signin_window.oidc import OIDCConfig
    from starlette.testclient import TestClient

    from newsclip.archive import ArchiveStore
    from newsclip.connections import ConnectionsConfig
    from newsclip.errors import PersistenceError
    from newsclip.standalone import build_standalone_app
    from newsclip.tenancy import add_user

    registry = tmp_path / "users.json"
    add_user(registry, "alice", tmp_path / "alice.token")
    add_user(registry, "bob", tmp_path / "bob.token")

    monkeypatch.setenv("NEWSCLIP_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("NEWSCLIP_PROVIDER_ALLOWLIST", "cnbc")
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", "1")
    monkeypatch.setenv(
        "NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH",
        str(tmp_path / "readonly" / "archive-ro.sqlite3"),
    )

    provider = Provider()
    oidc_config = ConnectionsConfig(
        OIDCConfig(
            provider.issuer,
            "newsclip-ui",
            "http://127.0.0.1",
            tmp_path / "oidc-sessions",
            required_group="example-users",
            cookie_name="__Host-newsclip-connections",
            allow_loopback_http=True,
        ),
        "person_id",
        {},
    )

    # Part 1: Startup snapshot publication failure must close all constructed services.
    created_services: list[NewsclipService] = []
    from newsclip import standalone as standalone_module
    from newsclip.composition import build_mcp_service as real_build_mcp_service

    def tracking_build_mcp_service(**kwargs: Any) -> NewsclipService:
        svc = real_build_mcp_service(**kwargs)
        created_services.append(svc)
        return svc

    monkeypatch.setattr(
        "newsclip.composition.build_mcp_service", tracking_build_mcp_service
    )

    def fail_publish(_self: ArchiveStore) -> Path | None:
        raise PersistenceError("injected startup snapshot failure")

    monkeypatch.setattr(ArchiveStore, "publish_readonly_snapshot", fail_publish)

    with pytest.raises(PersistenceError, match="injected startup snapshot failure"):
        build_standalone_app(
            users_path=registry,
            public_url="http://127.0.0.1",
            login_token="t" * 32,
            connections_config=oidc_config,
            oidc_transport=provider.transport(),
        )

    assert len(created_services) == 2
    assert all(svc._closed for svc in created_services)

    # Part 2: Shutdown must drain an in-flight live check BEFORE closing services.
    monkeypatch.undo()
    monkeypatch.setenv("NEWSCLIP_STATE_HOME", str(tmp_path / "state2"))
    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(tmp_path / "data2"))
    monkeypatch.setenv("NEWSCLIP_PROVIDER_ALLOWLIST", "cnbc")

    check_entered = threading.Event()
    observed_closed_during_check: list[bool] = []

    class _CheckService(NewsclipService):
        def session_checkpoint(self, provider_key: str):
            check_entered.set()
            time.sleep(0.15)
            observed_closed_during_check.append(self._closed)
            return SimpleNamespace(provider=provider_key)

    class _LoginProvider:
        key = "ft"
        login_recipe = object()
        capabilities = ProviderCapabilities(
            session_kind="cookie",
            retrieval_transport="http",
            search_transport="http",
        )

    built: dict[str, _CheckService] = {}

    def make_service(user: str) -> _CheckService:
        svc = _CheckService(
            ProviderRegistry([_LoginProvider()]),
            _DummyHttp(),
            _DummyExtractor(),
        )
        built[user] = svc
        return svc

    app = standalone_module.build_standalone_app(
        users_path=registry,
        public_url="http://127.0.0.1",
        login_token="t" * 32,
        service_factory=make_service,
        connections_config=oidc_config,
        oidc_transport=provider.transport(),
    )
    connections = app.state.connections
    connections.controls["alice"] = SimpleNamespace(
        status=lambda _provider: {"phase": 0, "revision": "rev-1"}
    )

    with TestClient(app):
        assert connections.start_check("alice", "ft") is True
        assert check_entered.wait(timeout=2.0)

    assert observed_closed_during_check == [False]
    assert built["alice"]._closed is True
    assert built["bob"]._closed is True


def test_standalone_search_start_timeout_and_concurrent_check_shutdown_safety(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Timed-out search_start cancels work and concurrent check cannot revive close."""

    pytest.importorskip("signin_window")
    pytest.importorskip("fastmcp")
    pytest.importorskip("starlette")
    from oidc_provider import Provider
    from signin_window.oidc import OIDCConfig
    from starlette.testclient import TestClient

    from newsclip.connections import ConnectionsConfig
    from newsclip.standalone import build_standalone_app
    from newsclip.tenancy import add_user

    registry = tmp_path / "users.json"
    alice_token = tmp_path / "alice.token"
    add_user(registry, "alice", alice_token)
    token_value = alice_token.read_text(encoding="utf-8").strip()

    monkeypatch.setenv("NEWSCLIP_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("NEWSCLIP_PROVIDER_ALLOWLIST", "cnbc")

    blocker_started = threading.Event()
    release_blocker = threading.Event()
    provider_calls = 0
    guard = threading.Lock()
    bounded_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="test-st-srch")
    monkeypatch.setattr(
        service_module, "_federated_search_executor", lambda: bounded_pool
    )
    monkeypatch.setattr(FederatedSearchPager, "_BATCH_DEADLINE_SECONDS", 0.05)

    class _Provider:
        key = "p1"
        login_recipe = object()
        capabilities = ProviderCapabilities(
            session_kind="none",
            retrieval_transport="http",
            search_transport="http",
            requires_session_for_search=False,
        )

        def rate_budget(self) -> RateBudget:
            return RateBudget(requests_per_second=100.0, burst=100)

        def owns_url(self, url: str) -> bool:
            return url.startswith("https://p1.example/")

        def search_page(
            self,
            _http: Any,
            _session: Any,
            _query: str,
            _filters: SearchFilters,
            *,
            next_url: str | None = None,
            metadata_fetch_budget: int | None = None,
        ) -> ProviderSearchPage:
            nonlocal provider_calls
            with guard:
                provider_calls += 1
            return ProviderSearchPage(results=(), next_url=None)

    created: list[NewsclipService] = []

    def make_service(_user: str) -> NewsclipService:
        svc = NewsclipService(
            ProviderRegistry([_Provider()]),
            _DummyHttp(),
            _DummyExtractor(),
        )
        created.append(svc)
        return svc

    oidc_provider = Provider()
    oidc_config = ConnectionsConfig(
        OIDCConfig(
            oidc_provider.issuer,
            "newsclip-ui",
            "http://127.0.0.1",
            tmp_path / "oidc-sessions",
            required_group="example-users",
            cookie_name="__Host-newsclip-connections",
            allow_loopback_http=True,
        ),
        "person_id",
        {},
    )

    app = build_standalone_app(
        users_path=registry,
        public_url="http://127.0.0.1",
        login_token="t" * 32,
        service_factory=make_service,
        connections_config=oidc_config,
        oidc_transport=oidc_provider.transport(),
    )
    assert len(created) == 1
    connections = app.state.connections
    connections.controls["alice"] = SimpleNamespace(
        status=lambda _provider: {"phase": 0, "revision": "rev-1"}
    )

    # Part 1: Timed-out search_start cancels queued work when worker frees up.
    try:

        def occupy() -> None:
            blocker_started.set()
            release_blocker.wait(timeout=5.0)

        blocker = bounded_pool.submit(occupy)
        assert blocker_started.wait(timeout=2.0)

        # Part 2 hook: pause start_check right after first _closed check,
        # let shutdown complete, then resume adapter._service_ready().
        entered_resolve = threading.Event()
        resume_resolve = threading.Event()
        alice_adapter = connections.adapters["alice"]
        real_ready = alice_adapter._service_ready

        def paused_ready() -> NewsclipService:
            entered_resolve.set()
            assert resume_resolve.wait(timeout=5.0)
            return real_ready()

        check_result: list[bool] = []
        check_thread: threading.Thread | None = None

        with TestClient(app, base_url="http://127.0.0.1") as client:
            headers = {"Authorization": f"Bearer {token_value}"}
            for _ in range(2):
                resp = client.post(
                    "/users/alice/api/search_start",
                    json={"query": "rates"},
                    headers=headers,
                )
                assert resp.status_code == 200
                body = resp.json()
                assert body["ok"] is False

            release_blocker.set()
            blocker.result(timeout=2.0)
            assert provider_calls == 0

            # Start concurrent start_check and pause it before _service_ready().
            alice_adapter._service_ready = paused_ready  # type: ignore[method-assign]
            check_thread = threading.Thread(
                target=lambda: check_result.append(
                    connections.start_check("alice", "p1")
                )
            )
            check_thread.start()
            assert entered_resolve.wait(timeout=2.0)
        # Standalone shutdown has now completed while check_thread was paused.
        resume_resolve.set()
        assert check_thread is not None
        check_thread.join(timeout=5.0)
        assert check_result == [False]
    finally:
        release_blocker.set()
        bounded_pool.shutdown(wait=True)

    # No fresh service was created after shutdown and the initial one is closed.
    assert len(created) == 1
    assert created[0]._closed is True


def test_connections_queued_check_revalidates_revision_across_replacement(tmp_path):
    pytest.importorskip("signin_window")
    from signin_window.oidc import OIDCConfig

    from newsclip.connections import Connections, ConnectionsConfig

    release_blockers = threading.Event()
    blockers_started = threading.Barrier(5)
    checkpoint_revisions: list[str] = []
    checkpoint_lock = threading.Lock()
    state = {"phase": 0, "revision": "rev-1"}

    class _Service:
        def __init__(self) -> None:
            self._registry = SimpleNamespace(
                get=lambda _p: SimpleNamespace(login_recipe=object())
            )

        def session_checkpoint(self, provider: str) -> None:
            if provider.startswith("blocker-"):
                blockers_started.wait(timeout=5.0)
                release_blockers.wait(timeout=5.0)
                return
            with checkpoint_lock:
                checkpoint_revisions.append(state["revision"])

    service = _Service()
    adapter = SimpleNamespace(_service_ready=lambda: service, _closed=False)
    controls = SimpleNamespace(
        status=lambda p: (
            {"phase": 0, "revision": f"rev-{p}"}
            if p.startswith("blocker-")
            else dict(state)
        )
    )
    config = ConnectionsConfig(
        OIDCConfig(
            "https://issuer.test",
            "newsclip-ui",
            "http://127.0.0.1",
            tmp_path / "oidc",
            required_group="example-users",
            cookie_name="__Host-newsclip-connections",
            allow_loopback_http=True,
        ),
        "person_id",
        {},
    )
    connections = Connections(
        config,
        tmp_path / "users.json",
        clock=lambda: 1000.0,
    )
    connections.adapters["alice"] = adapter
    connections.controls["alice"] = controls
    try:
        # 1) Occupy all 4 workers, queue rev-1, replace with rev-2, queue rev-2,
        # then release workers: only rev-2 must invoke session_checkpoint.
        for i in range(4):
            assert connections.start_check("alice", f"blocker-{i}") is True
        blockers_started.wait(timeout=5.0)

        assert connections.start_check("alice", "ft") is True
        state["revision"] = "rev-2"
        assert connections.start_check("alice", "ft") is True

        release_blockers.set()
        connections.wait_checks(timeout=5.0)
        assert checkpoint_revisions == ["rev-2"]

        # 2) Occupy workers again, queue rev-3, replace with rev-4 WITHOUT
        # queuing a second check: stale rev-3 must not run against rev-4.
        checkpoint_revisions.clear()
        release_blockers.clear()
        blockers_started = threading.Barrier(5)
        state["revision"] = "rev-3"
        for i in range(4, 8):
            assert connections.start_check("alice", f"blocker-{i}") is True
        blockers_started.wait(timeout=5.0)

        assert connections.start_check("alice", "ft") is True
        state["revision"] = "rev-4"

        release_blockers.set()
        connections.wait_checks(timeout=5.0)
        assert checkpoint_revisions == []
    finally:
        release_blockers.set()
        connections.close()


def test_passive_datadome_wait_respects_remaining_operation_deadline():
    from newsclip.datadome import DataDomeSliderMechanic

    now = [98.7]
    waits: list[float] = []

    def clock() -> float:
        return now[0]

    class _FakePage:
        url = "https://publisher.test/article"
        frames = ()

        def content(self) -> str:
            return (
                "<html><title>publisher.test</title>"
                "<body>https://geo.captcha-delivery.com/interstitial/?initialCid=x</body>"
                "</html>"
            )

        def wait_for_timeout(self, ms: float) -> None:
            waits.append(float(ms))
            now[0] += float(ms) / 1000.0

    class _FakeBrowser:
        page = _FakePage()

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    # Passive DataDome mechanic (15s default budget) with only 1.3s remaining on
    # a 100s operation deadline must stop at 100.0s instead of consuming 15s.
    resolver = ChallengeResolver(
        {
            ChallengeVendor.DATADOME: DataDomeSliderMechanic(
                wall_budget_seconds=15, max_drags=0
            )
        },
        detector=lambda _b: ChallengeDetection(
            vendor=ChallengeVendor.DATADOME,
            state=ChallengeState.INTERACTIVE,
        ),
    )
    with challenge_deadline(100.0, clock=clock):
        resolution = resolver.resolve(
            _FakeBrowser(),
            ChallengeMode.AUTO,
            acceptance=_NeverProbe(),
            acceptance_vendor=ChallengeVendor.DATADOME,
        )

    assert resolution.status is ChallengeResolutionStatus.BLOCKED
    assert now[0] == pytest.approx(100.0, abs=1e-6)
    assert sum(waits) == pytest.approx(1300.0, abs=1e-6)


def test_connections_check_revalidates_after_paused_control_read_and_close(tmp_path):
    pytest.importorskip("signin_window")
    from signin_window.oidc import OIDCConfig

    from newsclip.connections import Connections, ConnectionsConfig

    config = ConnectionsConfig(
        OIDCConfig(
            "https://issuer.test",
            "newsclip-ui",
            "http://127.0.0.1",
            tmp_path / "oidc",
            required_group="example-users",
            cookie_name="__Host-newsclip-connections",
            allow_loopback_http=True,
        ),
        "person_id",
        {},
    )

    # Sub-case A: control read pauses after capturing rev-1 while rev-2 replaces it.
    paused_read_entered = threading.Event()
    release_paused_read = threading.Event()
    checkpoint_calls: list[str] = []
    checkpoint_lock = threading.Lock()
    state = {"phase": 0, "revision": "rev-1"}
    status_calls = 0

    class _Service:
        def __init__(self) -> None:
            self._registry = SimpleNamespace(
                get=lambda _p: SimpleNamespace(login_recipe=object())
            )

        def session_checkpoint(self, provider: str) -> None:
            with checkpoint_lock:
                checkpoint_calls.append(f"{provider}:{state['revision']}")

    def paused_status(_provider: str) -> dict[str, Any]:
        nonlocal status_calls
        status_calls += 1
        snapshot = dict(state)
        # Call 1 is start_check(rev-1); call 2 is run_check(rev-1)'s live read.
        if status_calls == 2:
            paused_read_entered.set()
            release_paused_read.wait(timeout=5.0)
        return snapshot

    service = _Service()
    adapter = SimpleNamespace(_service_ready=lambda: service, _closed=False)
    connections = Connections(config, tmp_path / "users.json", clock=lambda: 1000.0)
    connections.adapters["alice"] = adapter
    connections.controls["alice"] = SimpleNamespace(status=paused_status)
    try:
        assert connections.start_check("alice", "ft") is True
        assert paused_read_entered.wait(timeout=5.0)
        state["revision"] = "rev-2"
        assert connections.start_check("alice", "ft") is True
        release_paused_read.set()
        connections.wait_checks(timeout=5.0)
        assert checkpoint_calls == ["ft:rev-2"]
    finally:
        release_paused_read.set()
        connections.close()

    # Sub-case B: close(wait=False) runs while worker is paused inside control read.
    paused_close_entered = threading.Event()
    release_close_read = threading.Event()
    close_checkpoints: list[str] = []
    close_calls = 0

    class _CloseService:
        def __init__(self) -> None:
            self._registry = SimpleNamespace(
                get=lambda _p: SimpleNamespace(login_recipe=object())
            )

        def session_checkpoint(self, provider: str) -> None:
            close_checkpoints.append(provider)

    def close_paused_status(_provider: str) -> dict[str, Any]:
        nonlocal close_calls
        close_calls += 1
        snapshot = {"phase": 0, "revision": "rev-1"}
        if close_calls == 2:
            paused_close_entered.set()
            release_close_read.wait(timeout=5.0)
        return snapshot

    close_service = _CloseService()
    close_adapter = SimpleNamespace(_service_ready=lambda: close_service, _closed=False)
    closing = Connections(config, tmp_path / "users2.json", clock=lambda: 1000.0)
    closing.adapters["alice"] = close_adapter
    closing.controls["alice"] = SimpleNamespace(status=close_paused_status)
    try:
        assert closing.start_check("alice", "ft") is True
        assert paused_close_entered.wait(timeout=5.0)
        closing.close(wait=False)
        release_close_read.set()
        closing.wait_checks(timeout=5.0)
        assert close_checkpoints == []
    finally:
        release_close_read.set()
        closing.close()


def test_passive_datadome_wait_recomputes_budget_after_geometry_lookup():
    from newsclip.datadome import DataDomeSliderMechanic

    now = [98.7]
    waits: list[float] = []

    def clock() -> float:
        return now[0]

    class _SlowGeometryPage:
        url = "https://publisher.test/article"

        @property
        def frames(self) -> tuple[Any, ...]:
            # Geometry lookup consumes the remaining 1.3s operation budget.
            now[0] = 100.0
            return ()

        def content(self) -> str:
            return (
                "<html><title>publisher.test</title>"
                "<body>https://geo.captcha-delivery.com/interstitial/?initialCid=x</body>"
                "</html>"
            )

        def wait_for_timeout(self, ms: float) -> None:
            waits.append(float(ms))
            now[0] += float(ms) / 1000.0

    class _FakeBrowser:
        page = _SlowGeometryPage()

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    resolver = ChallengeResolver(
        {
            ChallengeVendor.DATADOME: DataDomeSliderMechanic(
                wall_budget_seconds=15, max_drags=0
            )
        },
        detector=lambda _b: ChallengeDetection(
            vendor=ChallengeVendor.DATADOME,
            state=ChallengeState.INTERACTIVE,
        ),
    )
    with challenge_deadline(100.0, clock=clock):
        resolution = resolver.resolve(
            _FakeBrowser(),
            ChallengeMode.AUTO,
            acceptance=_NeverProbe(),
            acceptance_vendor=ChallengeVendor.DATADOME,
        )

    assert resolution.status is ChallengeResolutionStatus.BLOCKED
    assert now[0] == pytest.approx(100.0, abs=1e-6)
    assert waits == []


def test_connections_stale_check_or_status_read_cannot_cancel_newer_revision(tmp_path):
    pytest.importorskip("signin_window")
    from signin_window.oidc import OIDCConfig

    from newsclip.connections import Connections, ConnectionsConfig

    config = ConnectionsConfig(
        OIDCConfig(
            "https://issuer.test",
            "newsclip-ui",
            "http://127.0.0.1",
            tmp_path / "oidc",
            required_group="example-users",
            cookie_name="__Host-newsclip-connections",
            allow_loopback_http=True,
        ),
        "person_id",
        {},
    )
    stale_caller_paused = threading.Event()
    release_stale_caller = threading.Event()
    checkpoint_revisions: list[str] = []
    checkpoint_lock = threading.Lock()
    state = {"phase": 0, "revision": "rev-1"}
    status_calls = 0
    status_lock = threading.Lock()

    class _Service:
        def __init__(self) -> None:
            self._registry = SimpleNamespace(
                get=lambda _p: SimpleNamespace(login_recipe=object())
            )

        def session_checkpoint(self, provider: str) -> None:
            with checkpoint_lock:
                checkpoint_revisions.append(f"{provider}:{state['revision']}")

    def controls_status(_provider: str) -> dict[str, Any]:
        with status_lock:
            nonlocal status_calls
            status_calls += 1
            call_num = status_calls
            snapshot = dict(state)
        if call_num == 1:
            stale_caller_paused.set()
            release_stale_caller.wait(timeout=5.0)
        return snapshot

    service = _Service()
    adapter = SimpleNamespace(_service_ready=lambda: service, _closed=False)
    connections = Connections(config, tmp_path / "users.json", clock=lambda: 1000.0)
    connections.adapters["alice"] = adapter
    connections.controls["alice"] = SimpleNamespace(status=controls_status)
    try:
        stale_result: list[bool] = []
        stale_thread = threading.Thread(
            target=lambda: stale_result.append(connections.start_check("alice", "ft"))
        )
        stale_thread.start()
        assert stale_caller_paused.wait(timeout=5.0)

        # Rotate to rev-2 and start a fresh check while stale caller is paused.
        state["revision"] = "rev-2"
        assert connections.start_check("alice", "ft") is True

        # A stale statuses() read for rev-1 must not delete rev-2's check record.
        assert connections._current_check("alice", "ft", "rev-1") is None
        assert connections._current_check("alice", "ft", "rev-2") is not None

        release_stale_caller.set()
        stale_thread.join(timeout=5.0)
        connections.wait_checks(timeout=5.0)

        assert checkpoint_revisions == ["ft:rev-2"]
        record = connections._current_check("alice", "ft", "rev-2")
        assert record is not None
        assert record["state"] == "passed"
    finally:
        release_stale_caller.set()
        connections.close()


def test_active_datadome_drag_and_perimeterx_approach_respect_deadline():
    from newsclip.datadome import DataDomeSliderMechanic

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    # 1) DataDome drag started with 0.20s left on a 1.30s deadline stops at 1.30s.
    dd_now = [1.10]
    mouse_events: list[str] = []

    def dd_clock() -> float:
        return dd_now[0]

    def dd_sleep(seconds: float) -> None:
        dd_now[0] += seconds

    class _FakeMouse:
        def move(self, _x: float, _y: float, *, steps: int = 1) -> None:
            mouse_events.append(f"move:{steps}")

        def down(self) -> None:
            mouse_events.append("down")

        def up(self) -> None:
            mouse_events.append("up")

    class _BoxLocator:
        def __init__(self, box: dict[str, float]) -> None:
            self._box = box

        @property
        def first(self) -> Any:
            return self

        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self, timeout: float = 0) -> bool:
            return True

        def bounding_box(self, timeout: float = 0) -> dict[str, float]:
            return dict(self._box)

    class _FakeDDFrame:
        url = "https://geo.captcha-delivery.com/captcha/?initialCid=x"

        def locator(self, selector: str) -> Any:
            if "sliderContainer" in selector or "sliderbg" in selector:
                return _BoxLocator(
                    {"x": 100.0, "y": 200.0, "width": 250.0, "height": 40.0}
                )
            return _BoxLocator({"x": 100.0, "y": 200.0, "width": 40.0, "height": 40.0})

    class _FakeDDPage:
        url = "https://publisher.test/article"
        frames = (_FakeDDFrame(),)
        mouse = _FakeMouse()

        def wait_for_timeout(self, ms: float) -> None:
            dd_now[0] += float(ms) / 1000.0

    dd_browser = PatchrightMintContext(context=None, page=_FakeDDPage())
    with challenge_deadline(1.30, clock=dd_clock):
        dd_result = DataDomeSliderMechanic(
            wall_budget_seconds=15.0,
            max_drags=1,
            clock=dd_clock,
            sleep=dd_sleep,
        ).solve(dd_browser, _NeverProbe())

    assert dd_result.accepted is False
    assert dd_now[0] == pytest.approx(1.30, abs=1e-6)
    assert "down" in mouse_events and mouse_events[-1] == "up"

    # 2) PerimeterX approach started with 0.10s left on a 1.30s deadline stops at 1.30s
    #    without pressing pointer.down().
    px_now = [1.20]
    px_events: list[str] = []

    def px_clock() -> float:
        return px_now[0]

    def px_sleep(seconds: float) -> None:
        px_now[0] += seconds

    class _FakePXMouse:
        def move(self, _x: float, _y: float, *, steps: int = 1) -> None:
            px_events.append(f"move:{steps}")

        def down(self) -> None:
            px_events.append("down")

        def up(self) -> None:
            px_events.append("up")

    class _FakePXControl:
        @property
        def first(self) -> Any:
            return self

        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self) -> bool:
            return True

        def bounding_box(self) -> dict[str, float]:
            return {"x": 100.0, "y": 200.0, "width": 200.0, "height": 50.0}

        def inner_text(self, timeout: float = 0) -> str:
            return "Press & Hold"

    class _FakePXPage:
        url = "https://publisher.test/article"
        frames: tuple[Any, ...] = ()
        mouse = _FakePXMouse()

        def locator(self, selector: str) -> Any:
            if "px-captcha" in selector or "Press" in selector:
                return _FakePXControl()
            return SimpleNamespace(count=lambda: 0)

        def wait_for_timeout(self, ms: float) -> None:
            px_now[0] += float(ms) / 1000.0

    px_browser = PatchrightMintContext(context=None, page=_FakePXPage())
    with challenge_deadline(1.30, clock=px_clock):
        px_result = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            hold_seconds=12.0,
            clock=px_clock,
            sleep=px_sleep,
            random_source=lambda: 0.5,
        ).solve(px_browser, _NeverProbe())

    assert px_result.accepted is False
    assert px_now[0] == pytest.approx(1.30, abs=1e-6)
    assert px_events and "down" not in px_events


def test_perimeterx_bounds_diagnostic_captures_and_releases_immediately_on_expiry():
    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    class _FakePXControl:
        @property
        def first(self) -> Any:
            return self

        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self) -> bool:
            return True

        def bounding_box(self) -> dict[str, float]:
            return {"x": 100.0, "y": 200.0, "width": 200.0, "height": 50.0}

        def inner_text(self, timeout: float = 0) -> str:
            return "Press & Hold"

    # Case 1: 500ms captures with a 1.30s deadline; armed capture exhausts remaining
    # budget -> must cap timeout_ms, skip pointer.down(), and stop at 1.30s.
    now_a = [0.0]
    events_a: list[str] = []
    captures_a: list[tuple[str, int]] = []

    class _MouseA:
        def move(self, _x: float, _y: float, *, steps: int = 1) -> None:
            pass

        def down(self) -> None:
            events_a.append(f"down@{now_a[0]:.2f}")

        def up(self) -> None:
            events_a.append(f"up@{now_a[0]:.2f}")

    class _PageA:
        url = "https://publisher.test/article"
        frames: tuple[Any, ...] = ()
        mouse = _MouseA()

        def locator(self, selector: str) -> Any:
            if "px-captcha" in selector or "Press" in selector:
                return _FakePXControl()
            return SimpleNamespace(count=lambda: 0)

        def wait_for_timeout(self, ms: float) -> None:
            now_a[0] += float(ms) / 1000.0

    class _BrowserA:
        page = _PageA()

        def capture_diagnostic_screenshot(
            self, label: str, *, timeout_ms: int = 750
        ) -> bool:
            captures_a.append((label, timeout_ms))
            # Simulate a 500ms screenshot exhausting the 1.30s deadline during armed.
            now_a[0] += 0.50
            return True

    with challenge_deadline(1.30, clock=lambda: now_a[0]):
        result_a = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            hold_seconds=12.0,
            clock=lambda: now_a[0],
            sleep=lambda s: now_a.__setitem__(0, now_a[0] + s),
            random_source=lambda: 0.5,
        ).solve(_BrowserA(), _NeverProbe())

    assert result_a.accepted is False
    assert events_a == []
    assert all(timeout <= 750 for _, timeout in captures_a)
    assert any("-armed-" in label and timeout < 500 for label, timeout in captures_a)
    assert not any(
        tag in label
        for label, _ in captures_a
        for tag in ("-down-", "-pre-up-", "-released-", "-after")
    )

    # Case 2: pointer.down() starts with 0.25s left; down capture exhausts the
    # remaining budget -> must release immediately without pre-up/released/after.
    now_b = [0.0]
    events_b: list[str] = []
    captures_b: list[tuple[str, int]] = []

    class _MouseB:
        def move(self, _x: float, _y: float, *, steps: int = 1) -> None:
            pass

        def down(self) -> None:
            events_b.append(f"down@{now_b[0]:.2f}")

        def up(self) -> None:
            events_b.append(f"up@{now_b[0]:.2f}")

    class _PageB:
        url = "https://publisher.test/article"
        frames: tuple[Any, ...] = ()
        mouse = _MouseB()

        def locator(self, selector: str) -> Any:
            if "px-captcha" in selector or "Press" in selector:
                return _FakePXControl()
            return SimpleNamespace(count=lambda: 0)

        def wait_for_timeout(self, ms: float) -> None:
            now_b[0] += float(ms) / 1000.0

    class _BrowserB:
        page = _PageB()

        def capture_diagnostic_screenshot(
            self, label: str, *, timeout_ms: int = 750
        ) -> bool:
            captures_b.append((label, timeout_ms))
            # before/armed take 0.10s each; down capture consumes the rest.
            cost = 0.50 if "-down-" in label else 0.10
            now_b[0] += min(cost, timeout_ms / 1000.0)
            return True

    with challenge_deadline(0.80, clock=lambda: now_b[0]):
        result_b = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            hold_seconds=12.0,
            clock=lambda: now_b[0],
            sleep=lambda s: now_b.__setitem__(0, now_b[0] + s),
            random_source=lambda: 0.5,
        ).solve(_BrowserB(), _NeverProbe())

    assert result_b.accepted is False
    assert now_b[0] <= 0.80 + 1e-6
    assert len(events_b) == 2
    assert events_b[0].startswith("down@") and events_b[1] == "up@0.80"
    assert not any(
        tag in label
        for label, _ in captures_b
        for tag in ("-pre-up-", "-released-", "-after")
    )

    # Case 3: mid-hold capture exhausts deadline right before drift move ->
    # must break immediately without running a slow pointer.move() after expiry.
    now_c = [0.0]
    events_c: list[str] = []
    captures_c: list[tuple[str, int]] = []
    down_started = [False]

    class _MouseC:
        def move(self, _x: float, _y: float, *, steps: int = 1) -> None:
            if down_started[0]:
                now_c[0] += 0.20
                events_c.append(f"drift@{now_c[0]:.2f}")

        def down(self) -> None:
            down_started[0] = True
            events_c.append(f"down@{now_c[0]:.2f}")

        def up(self) -> None:
            events_c.append(f"up@{now_c[0]:.2f}")

    class _PageC:
        url = "https://publisher.test/article"
        frames: tuple[Any, ...] = ()
        mouse = _MouseC()

        def locator(self, selector: str) -> Any:
            if "px-captcha" in selector or "Press" in selector:
                return _FakePXControl()
            return SimpleNamespace(count=lambda: 0)

        def wait_for_timeout(self, ms: float) -> None:
            now_c[0] += float(ms) / 1000.0

    class _BrowserC:
        page = _PageC()

        def capture_diagnostic_screenshot(
            self, label: str, *, timeout_ms: int = 750
        ) -> bool:
            captures_c.append((label, timeout_ms))
            if "-holding-" in label:
                # Mid-hold capture consumes remaining budget to the deadline.
                now_c[0] = 2.57
            return True

    with challenge_deadline(2.57, clock=lambda: now_c[0]):
        result_c = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            hold_seconds=12.0,
            clock=lambda: now_c[0],
            sleep=lambda s: now_c.__setitem__(0, now_c[0] + s),
            random_source=lambda: 0.5,
        ).solve(_BrowserC(), _NeverProbe())

    assert result_c.accepted is False
    assert now_c[0] == pytest.approx(2.57, abs=1e-6)
    assert events_c[-1] == "up@2.57"

    # Case 4: hold_seconds is much shorter than overall_deadline; pre-up capture
    # must be bounded to the hold deadline, not overall_deadline.
    now_d = [0.0]
    captures_d: list[tuple[str, int]] = []
    probe_calls = [0]

    class _EarlyRejectProbe:
        def observe(self) -> ChallengeAcceptance:
            probe_calls[0] += 1
            if probe_calls[0] == 2:
                # Leave only 0.02s of the 1.0s hold_seconds budget while
                # overall_deadline (10.0s) still has >8s left.
                now_d[0] = 1.30
            if probe_calls[0] >= 2:
                return ChallengeAcceptance(
                    accepted=True, source=ChallengeAcceptanceSource.SURFACE_CLEAR
                )
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    class _MouseD:
        def move(self, _x: float, _y: float, *, steps: int = 1) -> None:
            pass

        def down(self) -> None:
            pass

        def up(self) -> None:
            pass

    class _PageD:
        url = "https://publisher.test/article"
        frames: tuple[Any, ...] = ()
        mouse = _MouseD()

        def locator(self, selector: str) -> Any:
            if "px-captcha" in selector or "Press" in selector:
                return _FakePXControl()
            return SimpleNamespace(count=lambda: 0)

        def wait_for_timeout(self, ms: float) -> None:
            now_d[0] += float(ms) / 1000.0

    class _BrowserD:
        page = _PageD()

        def capture_diagnostic_screenshot(
            self, label: str, *, timeout_ms: int = 750
        ) -> bool:
            captures_d.append((label, timeout_ms))
            return True

    with challenge_deadline(10.0, clock=lambda: now_d[0]):
        result_d = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            hold_seconds=1.0,
            clock=lambda: now_d[0],
            sleep=lambda s: now_d.__setitem__(0, now_d[0] + s),
            random_source=lambda: 0.5,
        ).solve(_BrowserD(), _EarlyRejectProbe())

    assert result_d.accepted is True
    pre_up_caps = [timeout for label, timeout in captures_d if "-pre-up-" in label]
    assert len(pre_up_caps) == 1
    assert pre_up_caps[0] <= 25


def test_trace_enabled_challenge_first_screenshot_bounded_to_operation_deadline(
    tmp_path: Path,
) -> None:
    """Trace-enabled challenge-first capture cannot overshoot remaining budget."""

    now = [100.0]
    screenshot_timeouts: list[int] = []

    def clock() -> float:
        return now[0]

    class _SlowScreenshotPage:
        url = "https://publisher.test/article"

        def screenshot(self, *, full_page: bool = False, timeout: int = 2_000) -> bytes:
            screenshot_timeouts.append(int(timeout))
            now[0] += float(timeout) / 1000.0
            return b"\x89PNG\r\n\x1a\n"

    class _SpyMechanic:
        vendor = ChallengeVendor.CLOUDFLARE_INTERSTITIAL

        def solve(self, _browser: object, acceptance: Any) -> ChallengeAcceptance:
            raise AssertionError("mechanic must not run with <1s budget")

    trace = RuntimeTrace(tmp_path / "runtime.jsonl", run_id="run-challenge-first-bound")
    browser = PatchrightMintContext(
        context=None,
        page=_SlowScreenshotPage(),
        trace=trace,
    )
    resolver = ChallengeResolver(
        {ChallengeVendor.CLOUDFLARE_INTERSTITIAL: _SpyMechanic()},
        detector=lambda _b: ChallengeDetection(
            vendor=ChallengeVendor.CLOUDFLARE_INTERSTITIAL,
            state=ChallengeState.INTERACTIVE,
        ),
        min_viable_seconds=1.0,
    )

    try:
        with browser.attempt(
            "browserish",
            AttemptPurpose.RETRIEVE,
            deadline=100.4,
            clock=clock,
        ):
            resolution = resolver.resolve(browser, ChallengeMode.AUTO)
            # An already-exhausted operation deadline skips non-failure captures.
            assert browser.capture_diagnostic_screenshot("paid-proof") is False
    finally:
        trace.close()

    assert resolution.status is ChallengeResolutionStatus.BLOCKED
    assert resolution.reason is ChallengeBlockReason.MECHANIC_FAILED
    assert screenshot_timeouts == [400]
    assert now[0] == pytest.approx(100.4, abs=1e-6)


def test_mechanics_bound_dom_bounding_box_and_text_timeouts_to_deadline() -> None:
    """PerimeterX and DataDome bound bounding_box/inner_text timeouts to deadline."""

    from newsclip.datadome import DataDomeSliderMechanic

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    # 1) PerimeterX bounding_box timeout capped to remaining 150ms on a 1.40s deadline.
    px_now = [1.25]
    px_box_timeouts: list[int] = []

    class _SlowPXBoxControl:
        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self) -> bool:
            return True

        def bounding_box(self, *, timeout: int = 30_000) -> dict[str, float] | None:
            px_box_timeouts.append(int(timeout))
            px_now[0] += float(timeout) / 1000.0
            return None

    class _PXPage:
        url = "https://publisher.test/article"
        frames: tuple[Any, ...] = ()

        def locator(self, selector: str) -> Any:
            if "Press" in selector:
                return _SlowPXBoxControl()
            return SimpleNamespace(count=lambda: 0)

        def wait_for_timeout(self, ms: float) -> None:
            px_now[0] += float(ms) / 1000.0

    px_browser = PatchrightMintContext(context=None, page=_PXPage())
    with challenge_deadline(1.40, clock=lambda: px_now[0]):
        px_result = PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            hold_seconds=12.0,
            clock=lambda: px_now[0],
            sleep=lambda s: px_now.__setitem__(0, px_now[0] + s),
            random_source=lambda: 0.5,
        ).solve(px_browser, _NeverProbe())

    assert px_result.accepted is False
    assert len(px_box_timeouts) == 1 and 0 < px_box_timeouts[0] <= 150
    assert px_now[0] == pytest.approx(1.40, abs=1e-6)

    # 2) DataDome passive bounding_box timeout capped to remaining 150ms (not 30s).
    dd_now = [1.25]
    dd_box_timeouts: list[int] = []

    class _SlowDDBoxLocator:
        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self) -> bool:
            return True

        def bounding_box(self, *, timeout: int = 30_000) -> dict[str, float] | None:
            dd_box_timeouts.append(int(timeout))
            dd_now[0] += float(timeout) / 1000.0
            return None

    class _DDFrame:
        url = "https://geo.captcha-delivery.com/interstitial/?initialCid=x"

        def locator(self, _selector: str) -> Any:
            return _SlowDDBoxLocator()

    class _DDPage:
        url = "https://publisher.test/article"
        frames = (_DDFrame(),)

        def wait_for_timeout(self, ms: float) -> None:
            dd_now[0] += float(ms) / 1000.0

    dd_browser = PatchrightMintContext(context=None, page=_DDPage())
    with challenge_deadline(1.40, clock=lambda: dd_now[0]):
        dd_result = DataDomeSliderMechanic(
            wall_budget_seconds=15.0,
            max_drags=0,
            clock=lambda: dd_now[0],
            sleep=lambda s: dd_now.__setitem__(0, dd_now[0] + s),
        ).solve(dd_browser, _NeverProbe())

    assert dd_result.accepted is False
    assert len(dd_box_timeouts) == 1 and 0 < dd_box_timeouts[0] <= 150
    assert dd_now[0] == pytest.approx(1.40, abs=1e-6)


def test_default_challenge_detector_bounds_native_bounding_box_to_deadline() -> None:
    """Default ChallengeResolver detector bounds native locator bounding_box waits."""

    from newsclip.challenges import ChallengeInfrastructureError

    now = [100.0]
    box_timeouts: list[int] = []

    def clock() -> float:
        return now[0]

    class _SlowNativeLocator:
        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self) -> bool:
            return True

        def bounding_box(self, *, timeout: int = 30_000) -> dict[str, float] | None:
            box_timeouts.append(int(timeout))
            now[0] += float(timeout) / 1000.0
            raise TimeoutError("locator bounding_box timed out")

    class _NativePage:
        def locator(self, selector: str) -> Any:
            if "iframe" in selector or "captcha" in selector or "cf-" in selector:
                return _SlowNativeLocator()
            return SimpleNamespace(count=lambda: 0)

        def evaluate(self, _expression: str) -> Any:
            return {"vendor": "none", "state": "none"}

    browser = PatchrightMintContext(context=None, page=_NativePage())
    resolver = ChallengeResolver({})

    with (
        challenge_deadline(100.15, clock=clock),
        pytest.raises(ChallengeInfrastructureError),
    ):
        resolver.resolve(browser, ChallengeMode.DETECT_ONLY)

    assert len(box_timeouts) == 1
    assert 0 < box_timeouts[0] <= 150
    assert now[0] == pytest.approx(100.15, abs=1e-6)


def test_evaluate_context_replaced_retries_respect_active_deadline() -> None:
    """CONTEXT_REPLACED retries never wait past the active operation deadline."""

    now = [100.0]
    waits: list[float] = []
    evaluate_calls = [0]

    def clock() -> float:
        return now[0]

    class _ReplacedPage:
        def evaluate(self, _expression: str) -> Any:
            evaluate_calls[0] += 1
            raise RuntimeError(
                "Execution context was destroyed, most likely because of a navigation"
            )

        def wait_for_timeout(self, ms: float) -> None:
            waits.append(float(ms))
            now[0] += float(ms) / 1000.0

    browser = PatchrightMintContext(context=None, page=_ReplacedPage())

    # 150ms budget < first retry delay (250ms): no retry sleep, fails immediately.
    with (
        browser.attempt(
            "browserish",
            AttemptPurpose.RETRIEVE,
            deadline=100.15,
            clock=clock,
        ),
        pytest.raises(RuntimeError, match="Execution context was destroyed"),
    ):
        browser.evaluate("() => 1")

    assert evaluate_calls[0] == 1
    assert waits == []
    assert now[0] == pytest.approx(100.0, abs=1e-6)

    # 400ms budget allows the 250ms retry but stops before the 500ms retry.
    evaluate_calls[0] = 0
    with (
        browser.attempt(
            "browserish",
            AttemptPurpose.RETRIEVE,
            deadline=100.40,
            clock=clock,
        ),
        pytest.raises(RuntimeError, match="Execution context was destroyed"),
    ):
        browser.evaluate("() => 1")

    assert evaluate_calls[0] == 2
    assert waits == [250.0]
    assert now[0] == pytest.approx(100.25, abs=1e-6)


def test_cloudflare_checkbox_rechecks_deadline_inside_challenge_action() -> None:
    """A delay inside run_challenge_action cannot dispatch a post-expiry click."""

    from newsclip.cloudflare_interstitial import CloudflareInterstitialMechanic

    now = [10.0]
    clicks: list[int] = []

    def clock() -> float:
        return now[0]

    class _FakeCheckbox:
        def is_visible(self) -> bool:
            return True

        def is_enabled(self) -> bool:
            return True

        def is_checked(self) -> bool:
            return False

        def click(self, *, timeout: int = 30_000) -> None:
            clicks.append(int(timeout))

        def dispose(self) -> None:
            pass

    class _FakeFrame:
        url = (
            "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile"
        )

        def is_detached(self) -> bool:
            return False

        def locator(self, _selector: str) -> Any:
            return SimpleNamespace(element_handles=lambda: [_FakeCheckbox()])

    class _FakePage:
        frames = (_FakeFrame(),)

        def evaluate(self, _expression: str) -> dict[str, str]:
            return {
                "vendor": "cloudflare_interstitial",
                "state": "interactive",
            }

        def wait_for_timeout(self, ms: float) -> None:
            now[0] += float(ms) / 1000.0

    class _SlowActionBrowser:
        page = _FakePage()

        def evaluate(self, expression: str) -> dict[str, str]:
            return self.page.evaluate(expression)

        def dispatch_challenge_action(self, dispatch: Any) -> Any:
            # Synchronous pre-dispatch recording consumes the remaining 10ms budget.
            now[0] += 0.02
            return dispatch()

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    with challenge_deadline(10.01, clock=clock):
        result = CloudflareInterstitialMechanic(
            wall_budget_seconds=15.0,
            clock=clock,
        ).solve(_SlowActionBrowser(), _NeverProbe())

    assert result.accepted is False
    assert clicks == []
    assert now[0] == pytest.approx(10.02, abs=1e-6)


def test_detector_outer_retry_and_viewport_evaluate_stop_at_deadline() -> None:
    """Neither outer context-replacement retries nor viewport reads run after expiry."""

    from newsclip.challenge_detection import (
        ChallengeDetectionError,
        detect_challenge,
        detect_challenge_for_reads,
    )

    # 1) Outer retry after context replacement at 160ms on a 150ms budget must not
    #    invoke page.evaluate() a second time.
    class _SlowReplacedPage:
        def __init__(self, now_ref: list[float], calls_ref: list[int]) -> None:
            self._now = now_ref
            self._calls = calls_ref

        def evaluate(self, _expression: str) -> Any:
            self._calls[0] += 1
            if self._calls[0] == 1:
                self._now[0] += 0.16
                raise RuntimeError(
                    "Execution context was destroyed, "
                    "most likely because of a navigation"
                )
            self._now[0] += 5.0
            return {"vendor": "none", "state": "none"}

        def wait_for_timeout(self, ms: float) -> None:
            self._now[0] += float(ms) / 1000.0

    for detector in (detect_challenge, detect_challenge_for_reads):
        now = [100.0]
        eval_calls = [0]

        def clock(now_ref: list[float] = now) -> float:
            return now_ref[0]

        browser = PatchrightMintContext(
            context=None,
            page=_SlowReplacedPage(now, eval_calls),
        )
        with (
            browser.attempt(
                "browserish",
                AttemptPurpose.RETRIEVE,
                deadline=100.15,
                clock=clock,
            ),
            pytest.raises(ChallengeDetectionError),
        ):
            detector(browser)

        assert eval_calls[0] == 1
        assert now[0] == pytest.approx(100.16, abs=1e-6)

    # 2) Bounding-box lookup consuming the entire 150ms budget must not be
    #    followed by an unguarded native viewport page.evaluate().
    from newsclip.challenge_detection import DETECTION_SCRIPT

    vp_now = [200.0]
    box_calls = [0]
    viewport_evals = [0]

    class _ExhaustingBoxLocator:
        def count(self) -> int:
            return 1

        def nth(self, _index: int) -> Any:
            return self

        def is_visible(self) -> bool:
            return True

        def bounding_box(self, *, timeout: int = 30_000) -> dict[str, float]:
            box_calls[0] += 1
            assert 0 < timeout <= 150
            vp_now[0] = 200.15
            return {"x": 10.0, "y": 10.0, "width": 100.0, "height": 50.0}

    class _ViewportPage:
        def locator(self, selector: str) -> Any:
            if "iframe" in selector or "captcha" in selector or "cf-" in selector:
                return _ExhaustingBoxLocator()
            return SimpleNamespace(count=lambda: 0)

        def evaluate(self, expression: str) -> Any:
            if expression == DETECTION_SCRIPT:
                return {"vendor": "none", "state": "none"}
            viewport_evals[0] += 1
            vp_now[0] += 5.0
            return {"width": 1280, "height": 720}

    vp_browser = PatchrightMintContext(context=None, page=_ViewportPage())
    with (
        challenge_deadline(200.15, clock=lambda: vp_now[0]),
        pytest.raises(ChallengeDetectionError),
    ):
        detect_challenge(vp_browser)

    assert box_calls[0] == 1
    assert viewport_evals[0] == 0
    assert vp_now[0] == pytest.approx(200.15, abs=1e-6)


def test_mechanics_stop_selector_and_frame_scans_at_deadline_expiry() -> None:
    """PerimeterX, DataDome, and Cloudflare stop scanning controls once expired."""

    from newsclip.cloudflare_interstitial import CloudflareInterstitialMechanic
    from newsclip.datadome import DataDomeSliderMechanic

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    # 1) PerimeterX: 1.5s budget where each empty count() takes 1.5s stops after 1 call.
    px_now = [0.0]
    px_counts = [0]

    class _SlowPXLocator:
        def count(self) -> int:
            px_counts[0] += 1
            px_now[0] += 1.5
            return 0

    class _SlowPXPage:
        frames: tuple[Any, ...] = ()

        def locator(self, _selector: str) -> Any:
            return _SlowPXLocator()

        def wait_for_timeout(self, ms: float) -> None:
            px_now[0] += float(ms) / 1000.0

    with challenge_deadline(1.5, clock=lambda: px_now[0]):
        PerimeterXHoldMechanic(
            wall_budget_seconds=45.0,
            clock=lambda: px_now[0],
            sleep=lambda s: px_now.__setitem__(0, px_now[0] + s),
        ).solve(PatchrightMintContext(context=None, page=_SlowPXPage()), _NeverProbe())

    assert px_counts[0] == 1
    assert px_now[0] == pytest.approx(1.5, abs=1e-6)

    # 2) DataDome: 1.5s budget with one eligible frame where each empty count()
    #    takes 1.5s stops after 1 call instead of scanning all 4 selectors.
    dd_now = [0.0]
    dd_counts = [0]

    class _SlowDDLocator:
        def count(self) -> int:
            dd_counts[0] += 1
            dd_now[0] += 1.5
            return 0

    class _SlowDDFrame:
        url = "https://geo.captcha-delivery.com/captcha/?initialCid=x"

        def locator(self, _selector: str) -> Any:
            return _SlowDDLocator()

    class _SlowDDPage:
        frames = (_SlowDDFrame(),)

        def wait_for_timeout(self, ms: float) -> None:
            dd_now[0] += float(ms) / 1000.0

    with challenge_deadline(1.5, clock=lambda: dd_now[0]):
        DataDomeSliderMechanic(
            wall_budget_seconds=15.0,
            max_drags=1,
            clock=lambda: dd_now[0],
            sleep=lambda s: dd_now.__setitem__(0, dd_now[0] + s),
        ).solve(PatchrightMintContext(context=None, page=_SlowDDPage()), _NeverProbe())

    assert dd_counts[0] == 1
    assert dd_now[0] == pytest.approx(1.5, abs=1e-6)

    # 3) Cloudflare: 1.5s budget with two eligible frames where each empty
    #    element_handles() takes 1.5s stops after the first frame.
    cf_now = [0.0]
    cf_scans = [0]

    class _SlowCFCheckboxLocator:
        def element_handles(self) -> list[Any]:
            cf_scans[0] += 1
            cf_now[0] += 1.5
            return []

    class _SlowCFFrame:
        url = (
            "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile"
        )

        def is_detached(self) -> bool:
            return False

        def locator(self, _selector: str) -> Any:
            return _SlowCFCheckboxLocator()

    class _SlowCFPage:
        frames = (_SlowCFFrame(), _SlowCFFrame())

        def wait_for_timeout(self, ms: float) -> None:
            cf_now[0] += float(ms) / 1000.0

    with challenge_deadline(1.5, clock=lambda: cf_now[0]):
        CloudflareInterstitialMechanic(
            wall_budget_seconds=15.0,
            clock=lambda: cf_now[0],
        ).solve(PatchrightMintContext(context=None, page=_SlowCFPage()), _NeverProbe())

    assert cf_scans[0] == 1
    assert cf_now[0] == pytest.approx(1.5, abs=1e-6)


def test_cloudflare_element_inspection_stops_between_checks_at_expiry() -> None:
    """is_visible exhausting the budget skips is_enabled/is_checked and disposes."""

    from newsclip.cloudflare_interstitial import CloudflareInterstitialMechanic

    class _NeverProbe:
        def observe(self) -> ChallengeAcceptance:
            return ChallengeAcceptance(
                accepted=False, source=ChallengeAcceptanceSource.NONE
            )

    # Case 1: initial _checkbox() inspection exhausts budget during is_visible().
    now1 = [0.0]
    calls1: list[str] = []
    disposed1 = [0]

    class _SlowElement1:
        def is_visible(self) -> bool:
            calls1.append("visible")
            now1[0] += 1.5
            return True

        def is_enabled(self) -> bool:
            calls1.append("enabled")
            now1[0] += 1.5
            return True

        def is_checked(self) -> bool:
            calls1.append("checked")
            now1[0] += 1.5
            return False

        def dispose(self) -> None:
            disposed1[0] += 1

    class _Frame1:
        url = (
            "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile"
        )

        def is_detached(self) -> bool:
            return False

        def locator(self, _selector: str) -> Any:
            return SimpleNamespace(
                element_handles=lambda: [_SlowElement1(), _SlowElement1()]
            )

    class _Page1:
        frames = (_Frame1(),)

        def wait_for_timeout(self, ms: float) -> None:
            now1[0] += float(ms) / 1000.0

    with challenge_deadline(1.5, clock=lambda: now1[0]):
        CloudflareInterstitialMechanic(
            wall_budget_seconds=15.0,
            clock=lambda: now1[0],
        ).solve(PatchrightMintContext(context=None, page=_Page1()), _NeverProbe())

    assert calls1 == ["visible"]
    assert disposed1[0] == 2
    assert now1[0] == pytest.approx(1.5, abs=1e-6)

    # Case 2: revalidation in solve() exhausts budget during is_visible().
    now2 = [0.0]
    calls2: list[str] = []
    disposed2 = [0]
    revalidating = [False]

    class _SlowElement2:
        def is_visible(self) -> bool:
            if revalidating[0]:
                calls2.append("visible")
                now2[0] += 1.5
            return True

        def is_enabled(self) -> bool:
            if revalidating[0]:
                calls2.append("enabled")
                now2[0] += 1.5
            return True

        def is_checked(self) -> bool:
            if revalidating[0]:
                calls2.append("checked")
                now2[0] += 1.5
            return False

        def click(self, *, timeout: int = 1000) -> None:
            calls2.append(f"click:{timeout}")

        def dispose(self) -> None:
            disposed2[0] += 1

    class _Frame2:
        url = (
            "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile"
        )

        def is_detached(self) -> bool:
            return False

        def locator(self, _selector: str) -> Any:
            return SimpleNamespace(element_handles=lambda: [_SlowElement2()])

    class _Page2:
        frames = (_Frame2(),)

        def evaluate(self, _expression: str) -> dict[str, str]:
            revalidating[0] = True
            return {
                "vendor": "cloudflare_interstitial",
                "state": "interactive",
            }

        def wait_for_timeout(self, ms: float) -> None:
            now2[0] += float(ms) / 1000.0

    with challenge_deadline(1.5, clock=lambda: now2[0]):
        CloudflareInterstitialMechanic(
            wall_budget_seconds=15.0,
            clock=lambda: now2[0],
        ).solve(PatchrightMintContext(context=None, page=_Page2()), _NeverProbe())

    assert calls2 == ["visible"]
    assert disposed2[0] == 1
    assert now2[0] == pytest.approx(1.5, abs=1e-6)
