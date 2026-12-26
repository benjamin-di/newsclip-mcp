"""Fail-first behavioral tests for Wave 2 Slice 2B hygiene & lifecycle contracts."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from newsclip import archive as archive_module
from newsclip import cli
from newsclip.archive import ArchiveStore
from newsclip.articles import build_article
from newsclip.browser_runtime.events import (
    HttpAttemptEvent,
    HttpAttemptOutcome,
    HttpOperationRole,
    HttpRetryReason,
    HttpRouteMode,
    RuntimeTrace,
    read_runtime_file,
)
from newsclip.errors import PersistenceError
from newsclip.extraction import TrafilaturaExtractor
from newsclip.models import AccessState, ArticleAssessment, RawFetch
from newsclip.providers.base import ProviderCapabilities
from newsclip.tenancy import add_user, current_user, user_scope

NOW = datetime(2026, 10, 25, tzinfo=UTC)


def _sample_article_inputs(article_id: str = "a-1"):
    html = (
        "<html><head><title>Sample Headline</title></head>"
        "<body><article><h1>Sample Headline</h1>"
        + ("<p>Enough article prose to pass extraction cleanly.</p>" * 12)
        + "</article></body></html>"
    ).encode("utf-8")
    url = f"https://example.test/articles/{article_id}"
    fetch = RawFetch(
        requested_url=url,
        final_url=url,
        http_status=200,
        content_type="text/html; charset=utf-8",
        retrieved_at=NOW,
        session_cookie_present=False,
        raw_html=html,
    )
    extraction = TrafilaturaExtractor().extract(fetch)
    assessment = ArticleAssessment(
        access_state=AccessState.FULL,
        reason="full_article_verified",
        identity_match=True,
        provider_article_id=article_id,
        canonical_url=url,
        word_count=extraction.word_count,
        session_cookie_present=False,
    )
    provider = SimpleNamespace(
        key="fixture",
        assessment_policy_version="test-v1",
        capabilities=ProviderCapabilities(
            session_kind="none",
            retrieval_transport="http",
            search_transport="http",
        ),
    )
    article = build_article(
        provider,
        fetch,
        extraction,
        assessment,
        extractor_name="trafilatura",
        extractor_version="test",
    )
    return article, fetch, assessment, extraction


def _http_event(index: int) -> HttpAttemptEvent:
    return HttpAttemptEvent(
        provider="ft",
        role=HttpOperationRole.FETCH,
        policy_attempt=1,
        retry_reason=HttpRetryReason.NONE,
        impersonate="chrome136",
        route_mode=HttpRouteMode.SHARED_AFFINITY,
        contention=False,
        outcome=HttpAttemptOutcome.RESPONSE,
        status=200,
        duration_ms=float(index),
    )


# ---------------------------------------------------------------------------
# Requirement 1: Single startup readonly-export owner per archive
# ---------------------------------------------------------------------------


def test_standalone_publishes_shared_archive_once_and_clears_user_scope_for_connections(
    monkeypatch, tmp_path
):
    pytest.importorskip("signin_window")
    pytest.importorskip("fastmcp")
    from oidc_provider import Provider
    from signin_window.oidc import OIDCConfig
    from starlette.testclient import TestClient

    from newsclip.connections import ConnectionsConfig
    from newsclip.standalone import build_standalone_app

    registry = tmp_path / "users.json"
    add_user(registry, "alice", tmp_path / "alice.token")
    add_user(registry, "bob", tmp_path / "bob.token")
    add_user(registry, "carol", tmp_path / "carol.token")

    data_root = tmp_path / "data"
    shared_archive = data_root / "archive.sqlite3"
    readonly_export = tmp_path / "readonly" / "archive-ro.sqlite3"
    monkeypatch.setenv("NEWSCLIP_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(data_root))
    monkeypatch.setenv("NEWSCLIP_PROVIDER_ALLOWLIST", "cnbc")
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", "1")
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH", str(readonly_export))

    publish_calls: list[Path] = []
    original_publish = ArchiveStore.publish_readonly_snapshot

    def counting_publish(self: ArchiveStore) -> Path | None:
        publish_calls.append(self.path.resolve())
        return original_publish(self)

    monkeypatch.setattr(ArchiveStore, "publish_readonly_snapshot", counting_publish)

    observed_users_in_from_env: list[str | None] = []
    provider = Provider()

    def fake_from_env(browser_origin: str) -> ConnectionsConfig:
        observed_users_in_from_env.append(current_user())
        return ConnectionsConfig(
            OIDCConfig(
                provider.issuer,
                "newsclip-ui",
                browser_origin,
                tmp_path / "oidc-sessions",
                required_group="example-users",
                cookie_name="__Host-newsclip-connections",
                allow_loopback_http=True,
            ),
            "person_id",
            {},
        )

    monkeypatch.setattr(ConnectionsConfig, "from_env", staticmethod(fake_from_env))

    # Even if a caller accidentally enters build_standalone_app under a user_scope,
    # ConnectionsConfig.from_env must see user_scope(None).
    with user_scope("alice"):
        app = build_standalone_app(
            users_path=registry,
            public_url="http://127.0.0.1",
            login_token="t" * 32,
            oidc_transport=provider.transport(),
        )

    assert observed_users_in_from_env == [None]
    assert publish_calls == [shared_archive.resolve()]
    assert readonly_export.exists()

    # Lifespan exit must cleanly close adapters/services without error.
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200


# ---------------------------------------------------------------------------
# Requirement 2: ReadonlyExportError distinguishes post-commit export failure
# ---------------------------------------------------------------------------


def test_archive_save_raises_readonly_export_error_with_committed_article(
    monkeypatch, tmp_path
):
    from newsclip.archive import ReadonlyExportError

    archive_path = tmp_path / "archive.sqlite3"
    readonly_path = tmp_path / "readonly" / "archive-ro.sqlite3"
    store = ArchiveStore(
        archive_path,
        registry=None,
        extractor=TrafilaturaExtractor(),
        readonly_export_path=readonly_path,
    )
    assert store.last_readonly_export_error is None

    article, fetch, assessment, extraction = _sample_article_inputs("ro-fail-1")

    def fail_publish() -> Path | None:
        raise PersistenceError("readonly export disk full")

    monkeypatch.setattr(store, "publish_readonly_snapshot", fail_publish)

    with pytest.raises(ReadonlyExportError) as exc_info:
        store.save("fixture", article, fetch, assessment, extraction)

    err = exc_info.value
    assert isinstance(err, PersistenceError)
    assert err.operation == "save"
    assert err.article is not None
    assert err.article.id == article.id
    assert store.last_readonly_export_error is not None
    assert "readonly export disk full" in store.last_readonly_export_error

    # Primary SQLite row remains committed on disk despite readonly export failure.
    committed = store.get(article.id)
    assert committed.id == article.id

    # Next successful publish clears last_readonly_export_error.
    monkeypatch.undo()
    published = store.publish_readonly_snapshot()
    assert published == readonly_path
    assert store.last_readonly_export_error is None

    # rebuild_fts also raises ReadonlyExportError with operation="rebuild_fts".
    monkeypatch.setattr(store, "publish_readonly_snapshot", fail_publish)
    with pytest.raises(ReadonlyExportError) as fts_exc:
        store.rebuild_fts()
    assert fts_exc.value.operation == "rebuild_fts"
    assert fts_exc.value.article is None
    assert store.last_readonly_export_error is not None


def test_publish_readonly_snapshot_records_symlink_validation_error(tmp_path):
    archive_path = tmp_path / "archive.sqlite3"
    readonly_path = tmp_path / "readonly" / "archive-ro.sqlite3"
    store = ArchiveStore(
        archive_path,
        registry=None,
        extractor=TrafilaturaExtractor(),
        readonly_export_path=readonly_path,
    )
    assert store.last_readonly_export_error is None

    # Replace destination with a symlink; validation error must populate status.
    target_other = tmp_path / "elsewhere.sqlite3"
    target_other.write_bytes(b"")
    readonly_path.unlink()
    readonly_path.symlink_to(target_other)

    with pytest.raises(PersistenceError, match="symlink"):
        store.publish_readonly_snapshot()

    assert store.last_readonly_export_error is not None
    assert "symlink" in store.last_readonly_export_error


def test_auto_archive_get_survives_readonly_export_failure_while_save_raises(
    monkeypatch, tmp_path
):
    from newsclip.archive import ReadonlyExportError
    from newsclip.network import RateBudget
    from newsclip.providers.registry import ProviderRegistry
    from newsclip.service import NewsclipService

    article, fetch, assessment, _extraction = _sample_article_inputs("auto-ro-1")

    class StubProvider:
        key = "fixture"
        assessment_policy_version = "test-v1"
        extraction_scope = None
        capabilities = ProviderCapabilities(
            session_kind="none",
            requires_session_for_retrieve=False,
            retrieval_transport="http",
            search_transport="http",
        )

        def owns_url(self, url: str) -> bool:
            return str(url).startswith("https://example.test/")

        def rate_budget(self):
            return RateBudget(requests_per_second=100.0, burst=100)

        def fetch(self, _transport, _session, _url: str) -> RawFetch:
            return fetch

        def assess(self, _url: str, _fetch: RawFetch, _extraction) -> ArticleAssessment:
            return assessment

        def extract_native(self, _fetch: RawFetch):
            return None

    class StubHttp:
        def close(self) -> None:
            pass

    archive_path = tmp_path / "archive.sqlite3"
    readonly_path = tmp_path / "readonly" / "archive-ro.sqlite3"
    store = ArchiveStore(
        archive_path,
        registry=None,
        extractor=TrafilaturaExtractor(),
        readonly_export_path=readonly_path,
    )

    def fail_publish() -> Path | None:
        raise PersistenceError("readonly export target unavailable")

    monkeypatch.setattr(store, "publish_readonly_snapshot", fail_publish)

    trace = RuntimeTrace(
        tmp_path / "traces" / "browser-1111222233334444.jsonl",
        run_id="browser-1111222233334444",
    )
    trace.write(_http_event(1))
    trace.note_diagnostic_loss("screenshot_capture", provider="ft")

    registry = ProviderRegistry([StubProvider()])
    service = NewsclipService(
        registry,
        StubHttp(),
        TrafilaturaExtractor(),
        archive=store,
        auto_archive_get=True,
        runtime_trace=trace,
    )

    try:
        # Auto-archive on get() tolerates ReadonlyExportError once SQLite commits.
        got = service.get(str(article.canonical_url))
        assert got.canonical_url == article.canonical_url
        assert store.get(got.id).id == got.id
        assert store.last_readonly_export_error is not None
        assert "readonly export target unavailable" in store.last_readonly_export_error

        # Explicit save() still surfaces ReadonlyExportError with committed article.
        with pytest.raises(ReadonlyExportError) as exc_info:
            service.save(str(article.canonical_url))
        assert exc_info.value.operation == "save"
        assert exc_info.value.article is not None
        assert exc_info.value.article.id == got.id
    finally:
        service.close()

    # NewsclipService.close() flushes pending diagnostic health cleanly.
    run = read_runtime_file(trace._path)
    assert [r.sequence for r in run.records] == [1, 2]
    assert [r.event.event for r in run.records] == [
        "http_attempt",
        "diagnostic_health",
    ]


def test_live_invocation_mirror_gating(monkeypatch):
    from newsclip.timing import live_invocation_mirror_enabled

    monkeypatch.delenv("NEWSCLIP_INVOCATION_ID", raising=False)
    monkeypatch.delenv("NEWSCLIP_LIVE_MODE", raising=False)
    monkeypatch.delenv("NEWSCLIP_TRACE_HOME", raising=False)
    assert live_invocation_mirror_enabled() is False

    # Ordinary CLI invocation does not mirror incidents.
    monkeypatch.setenv("NEWSCLIP_INVOCATION_ID", "cli-1234567890abcdef")
    assert live_invocation_mirror_enabled() is False

    # Explicit live-gate invocation with trace home or live mode mirrors incidents.
    monkeypatch.setenv("NEWSCLIP_INVOCATION_ID", "live-ft-warm-fixture")
    monkeypatch.setenv("NEWSCLIP_TRACE_HOME", "/tmp/traces")
    assert live_invocation_mirror_enabled() is True

    monkeypatch.delenv("NEWSCLIP_TRACE_HOME", raising=False)
    monkeypatch.setenv("NEWSCLIP_LIVE_MODE", "warm")
    assert live_invocation_mirror_enabled() is True


# ---------------------------------------------------------------------------
# Requirement 3: CLI server isolation & service cleanup
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "subcommand",
    ["serve", "signin-service", "mcp", "mcp-http"],
)
def test_cli_skips_timing_invocation_for_long_lived_servers(
    monkeypatch, tmp_path, subcommand
):
    monkeypatch.delenv("NEWSCLIP_INVOCATION_ID", raising=False)
    monkeypatch.delenv("NEWSCLIP_INVOCATION_OWNER_PID", raising=False)
    monkeypatch.delenv("NEWSCLIP_USERS_FILE", raising=False)
    monkeypatch.delenv("NEWSCLIP_USER", raising=False)

    observed: dict[str, object] = {}

    def fake_run_server(**kwargs):
        observed["invocation_id"] = os.environ.get("NEWSCLIP_INVOCATION_ID")
        observed["user"] = current_user()

    def fake_run_signin(**kwargs):
        observed["invocation_id"] = os.environ.get("NEWSCLIP_INVOCATION_ID")
        observed["user"] = current_user()

    def fake_run_stdio():
        observed["invocation_id"] = os.environ.get("NEWSCLIP_INVOCATION_ID")
        observed["user"] = current_user()

    def fake_run_http():
        observed["invocation_id"] = os.environ.get("NEWSCLIP_INVOCATION_ID")
        observed["user"] = current_user()

    import newsclip.mcp_server as mcp_server_mod
    import newsclip.signin as signin_mod
    import newsclip.standalone as standalone_mod

    monkeypatch.setattr(standalone_mod, "run_server", fake_run_server)
    monkeypatch.setattr(signin_mod, "run_signin_service", fake_run_signin)
    monkeypatch.setattr(mcp_server_mod, "run_stdio", fake_run_stdio)
    monkeypatch.setattr(mcp_server_mod, "run_http", fake_run_http)

    users_file = tmp_path / "users.json"
    args = [subcommand]
    if subcommand in {"serve", "signin-service"}:
        args.extend(["--users-file", str(users_file)])

    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    assert observed["invocation_id"] is None
    assert os.environ.get("NEWSCLIP_INVOCATION_ID") is None


def test_cli_user_scope_cleared_for_multi_user_and_preserved_for_single_user_mcp(
    monkeypatch, tmp_path
):
    import newsclip.mcp_server as mcp_server_mod
    import newsclip.signin as signin_mod
    import newsclip.standalone as standalone_mod

    monkeypatch.setenv("NEWSCLIP_USER", "alice")
    monkeypatch.delenv("NEWSCLIP_USERS_FILE", raising=False)

    observed: list[tuple[str, str | None]] = []

    monkeypatch.setattr(
        standalone_mod,
        "run_server",
        lambda **kwargs: observed.append(("serve", current_user())),
    )
    monkeypatch.setattr(
        signin_mod,
        "run_signin_service",
        lambda **kwargs: observed.append(("signin-service", current_user())),
    )
    monkeypatch.setattr(
        mcp_server_mod,
        "run_stdio",
        lambda: observed.append(("mcp", current_user())),
    )
    monkeypatch.setattr(
        mcp_server_mod,
        "run_http",
        lambda: observed.append(("mcp-http", current_user())),
    )

    runner = CliRunner()
    users_file = tmp_path / "users.json"

    # Single-user mcp and mcp-http MUST preserve NEWSCLIP_USER=alice.
    assert runner.invoke(cli.app, ["mcp"]).exit_code == 0
    assert runner.invoke(cli.app, ["mcp-http"]).exit_code == 0

    # Multi-user serve and signin-service MUST clear user_scope to None.
    assert (
        runner.invoke(cli.app, ["serve", "--users-file", str(users_file)]).exit_code
        == 0
    )
    assert (
        runner.invoke(
            cli.app, ["signin-service", "--users-file", str(users_file)]
        ).exit_code
        == 0
    )

    # Multi-user mcp-http (NEWSCLIP_USERS_FILE set) MUST clear user_scope to None.
    monkeypatch.setenv("NEWSCLIP_USERS_FILE", str(users_file))
    assert runner.invoke(cli.app, ["mcp-http"]).exit_code == 0

    assert observed == [
        ("mcp", "alice"),
        ("mcp-http", "alice"),
        ("serve", None),
        ("signin-service", None),
        ("serve", None),
    ]


def test_cli_short_lived_commands_close_services(monkeypatch):
    closed: list[str] = []

    class FakeService:
        def __init__(self, label: str) -> None:
            self.label = label

        def archive_integrity(self):
            from newsclip.models import ArchiveIntegrity, ArchiveIntegrityStatus

            return ArchiveIntegrity(
                ok=True,
                integrity=ArchiveIntegrityStatus.OK,
                foreign_key_violations=0,
                user_version=archive_module.SCHEMA_VERSION,
            )

        def session_status(self, provider: str):
            from newsclip.models import SessionHealth, SessionStatus

            return SessionHealth(provider=provider, status=SessionStatus.REQUIRED)

        def close(self) -> None:
            closed.append(self.label)

    monkeypatch.setattr(cli, "build_service", lambda: FakeService("service"))
    monkeypatch.setattr(cli, "build_auth_service", lambda: FakeService("auth"))

    runner = CliRunner()
    assert runner.invoke(cli.app, ["archive-integrity", "--json"]).exit_code == 0
    assert runner.invoke(cli.app, ["auth", "status", "ft", "--json"]).exit_code == 0
    assert closed == ["service", "auth"]


def test_cli_preserves_result_and_error_when_trace_close_fails(monkeypatch, tmp_path):
    from newsclip.errors import ProviderTransportError
    from newsclip.models import SearchResponse
    from newsclip.providers.registry import ProviderRegistry
    from newsclip.service import NewsclipService

    trace_path = tmp_path / "traces" / "browser-7777888899990000.jsonl"

    class _Http:
        def close(self) -> None:
            pass

    class _Provider:
        key = "fixture"
        capabilities = ProviderCapabilities(
            session_kind="none",
            retrieval_transport="http",
            search_transport="http",
            requires_session_for_search=False,
        )

    def make_service(*, fail_search: bool = False) -> NewsclipService:
        trace = RuntimeTrace(trace_path, run_id="browser-7777888899990000")
        trace.note_diagnostic_loss("event_write", provider="ft")
        monkeypatch.setattr(
            trace,
            "close",
            lambda: (_ for _ in ()).throw(OSError("injected trace close failure")),
        )

        class _Svc(NewsclipService):
            def search_many(self, query: str, filters=None, **kwargs):
                if fail_search:
                    raise ProviderTransportError("upstream unavailable")
                return SearchResponse(
                    query=query,
                    results=(),
                    sources=(),
                    has_more=False,
                )

        return _Svc(
            ProviderRegistry([_Provider()]),
            _Http(),
            TrafilaturaExtractor(),
            runtime_trace=trace,
        )

    runner = CliRunner()

    # 1) Successful JSON search must NOT be replaced by trace close OSError.
    monkeypatch.setattr(cli, "build_service", lambda: make_service(fail_search=False))
    ok_result = runner.invoke(cli.app, ["search", "earnings", "--json"])
    assert ok_result.exit_code == 0, ok_result.output
    parsed_ok = json.loads(ok_result.stdout)
    assert parsed_ok["query"] == "earnings"
    assert parsed_ok["results"] == []

    # 2) Structured provider error must NOT be replaced by trace close OSError.
    monkeypatch.setattr(cli, "build_service", lambda: make_service(fail_search=True))
    err_result = runner.invoke(cli.app, ["search", "earnings", "--json"])
    assert err_result.exit_code != 0
    assert err_result.exception is None or isinstance(err_result.exception, SystemExit)
    parsed_err = json.loads(err_result.output)
    assert parsed_err["ok"] is False
    assert parsed_err["category"] == "transport"


def test_cli_preserves_json_errors_and_results_when_browser_close_fails(monkeypatch):
    from newsclip.browser_runtime import BrowserRuntimeError, InfrastructureCategory
    from newsclip.errors import ProviderTransportError

    sample_article, _, _, _ = _sample_article_inputs("close-fail-1")
    close_calls: list[str] = []

    class _FailingCloseService:
        def __init__(self, mode: str) -> None:
            self._mode = mode

        def requires_browser_for_url(self, _url: str) -> bool:
            return False

        def get(self, _url: str, **_kwargs):
            if self._mode == "transport":
                raise ProviderTransportError("upstream timeout")
            return sample_article

        def save(self, _url: str, **_kwargs):
            if self._mode == "persistence":
                raise PersistenceError("disk full")
            return sample_article

        def close(self) -> None:
            close_calls.append(self._mode)
            raise BrowserRuntimeError(InfrastructureCategory.BROWSER_CLEANUP_FAILED)

    runner = CliRunner()

    # get --json with transport error keeps structured JSON error and exit 5.
    monkeypatch.setattr(cli, "build_service", lambda: _FailingCloseService("transport"))
    get_err = runner.invoke(
        cli.app, ["get", "https://example.test/articles/close-fail-1", "--json"]
    )
    assert get_err.exit_code == 5, get_err.output
    parsed_get_err = json.loads(get_err.output)
    assert parsed_get_err["ok"] is False
    assert parsed_get_err["category"] == "transport"

    # save --json with persistence error keeps structured JSON error and exit 6.
    monkeypatch.setattr(
        cli, "build_service", lambda: _FailingCloseService("persistence")
    )
    save_err = runner.invoke(
        cli.app, ["save", "https://example.test/articles/close-fail-1", "--json"]
    )
    assert save_err.exit_code == 6, save_err.output
    parsed_save_err = json.loads(save_err.output)
    assert parsed_save_err["ok"] is False
    assert parsed_save_err["category"] == "persistence"

    # Successful get --json still returns structured article JSON and exit 0.
    monkeypatch.setattr(cli, "build_service", lambda: _FailingCloseService("ok"))
    get_ok = runner.invoke(
        cli.app, ["get", "https://example.test/articles/close-fail-1", "--json"]
    )
    assert get_ok.exit_code == 0, get_ok.output
    parsed_get_ok = json.loads(get_ok.stdout)
    assert parsed_get_ok["id"] == sample_article.id

    assert close_calls == ["transport", "persistence", "ok"]


# ---------------------------------------------------------------------------
# Requirement 4: RuntimeTrace shutdown health-flush contract
# ---------------------------------------------------------------------------


def test_runtime_trace_close_flushes_pending_health_best_effort(monkeypatch, tmp_path):
    path = tmp_path / "traces" / "browser-0123456789abcdef.jsonl"
    trace = RuntimeTrace(path, run_id="browser-0123456789abcdef")
    trace.write(_http_event(1))
    trace.note_diagnostic_loss("screenshot_capture", provider="ft")
    trace.close()

    run = read_runtime_file(path)
    assert [r.sequence for r in run.records] == [1, 2]
    assert [r.event.event for r in run.records] == [
        "http_attempt",
        "diagnostic_health",
    ]
    assert run.records[1].event.screenshot_capture_failures == 1
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    # Persistent write/fsync failure during close() must remain best-effort.
    trace2 = RuntimeTrace(
        tmp_path / "traces" / "browser-ccddeeff00112233.jsonl",
        run_id="browser-ccddeeff00112233",
    )
    trace2.note_diagnostic_loss("event_write", provider="ft")
    monkeypatch.setattr(
        os,
        "fsync",
        lambda fd: (_ for _ in ()).throw(OSError("injected fsync failure")),
    )
    trace2.close()
