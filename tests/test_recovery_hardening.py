"""Recovery hardening: live readiness gates, passive read passage, telemetry."""

from __future__ import annotations

import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

from newsclip.acquisition import AcquisitionFailure
from newsclip.browser_retrieval import PatchrightBrowserRetriever
from newsclip.browser_runtime import LeaseManager
from newsclip.challenge_resolver import ChallengeResolutionStatus
from newsclip.challenges import ChallengeMode, ChallengeVendor
from newsclip.credential_readiness import (
    check_credential_readiness,
    credential_relay_available,
    planner_reachable,
)
from newsclip.errors import ProviderTransportError
from newsclip.models import LoginRequirement, SessionStatus
from newsclip.provider_config import BrowserRetrievalSpec
from newsclip.session_keeper import KeeperAction, KeeperResult
from newsclip.session_lifetimes import SessionLifetimeStore


def _resolution(
    status: ChallengeResolutionStatus,
    vendor: ChallengeVendor = ChallengeVendor.DATADOME,
    reason: str | None = "detect_only",
) -> SimpleNamespace:
    return SimpleNamespace(
        status=status,
        detection=SimpleNamespace(vendor=vendor),
        reason=SimpleNamespace(value=reason) if reason is not None else None,
    )


class _Resolver:
    def __init__(self, resolution: SimpleNamespace) -> None:
        self.resolution = resolution
        self.modes: list[ChallengeMode] = []

    def resolve(self, browser, mode):
        self.modes.append(mode)
        return self.resolution


def _retriever(
    tmp_path: Path,
    resolvers: dict,
    passive: dict | None = None,
    events: list | None = None,
) -> PatchrightBrowserRetriever:
    return PatchrightBrowserRetriever(
        lease_manager=LeaseManager(tmp_path / "leases"),
        policies={"provider": BrowserRetrievalSpec()},
        challenge_resolvers=resolvers,
        passive_challenge_resolvers=passive,
        challenge_events=(
            (lambda *items: events.append(items)) if events is not None else None
        ),
        challenge_mode=ChallengeMode.DETECT_ONLY,
        retain_profile=False,
    )


def test_detect_only_reads_still_run_close_themselves(tmp_path: Path) -> None:
    passive = _Resolver(_resolution(ChallengeResolutionStatus.CLEARED))
    events: list = []
    retriever = _retriever(
        tmp_path,
        {"provider": _Resolver(_resolution(ChallengeResolutionStatus.CLEARED))},
        passive={"provider": passive},
        events=events,
    )
    try:
        retriever._resolve_challenge("provider", SimpleNamespace())
    finally:
        retriever.close()

    assert passive.modes == [ChallengeMode.AUTO]
    assert events == [("provider", "datadome", "cleared", "passive", events[0][4])]


def test_detect_only_without_a_passive_mechanic_still_blocks(tmp_path: Path) -> None:
    events: list = []
    retriever = _retriever(
        tmp_path,
        {"provider": _Resolver(_resolution(ChallengeResolutionStatus.BLOCKED))},
        events=events,
    )
    try:
        with pytest.raises(
            ProviderTransportError, match="interactive challenge blocked"
        ):
            retriever._resolve_challenge("provider", SimpleNamespace())
    finally:
        retriever.close()

    assert events[0][2] == "blocked"
    assert events[0][3] == "auto"


def test_live_readiness_reports_a_dead_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OP_CONNECT_HOST", "http://relay.example:8080")
    monkeypatch.setenv("OP_CONNECT_TOKEN", "token")
    monkeypatch.delenv("OP_SERVICE_ACCOUNT_TOKEN", raising=False)
    monkeypatch.delenv("NEWSCLIP_CREDENTIAL_READER", raising=False)

    def refuse(*_args, **_kwargs):
        raise urllib.error.URLError("down")

    monkeypatch.setattr("urllib.request.urlopen", refuse)
    assert credential_relay_available() is False
    assert LoginRequirement.CREDENTIAL_RELAY in check_credential_readiness("ft").missing


def test_readiness_reports_a_planner_that_cannot_start(monkeypatch) -> None:
    monkeypatch.setenv("NEWSCLIP_VISION_PLANNER", "fake_planner:create")
    module = SimpleNamespace(create=lambda: SimpleNamespace(ready=lambda: False))
    monkeypatch.setitem(__import__("sys").modules, "fake_planner", module)
    assert planner_reachable("fake_planner:create") is False

    monkeypatch.setitem(
        __import__("sys").modules,
        "fake_planner",
        SimpleNamespace(create=lambda: SimpleNamespace(ready=lambda: True)),
    )
    assert planner_reachable("fake_planner:create") is True


def test_detect_only_mode_is_a_missing_mint_requirement(monkeypatch) -> None:
    monkeypatch.setenv("NEWSCLIP_CHALLENGE_MODE", "detect-only")
    assert (
        LoginRequirement.CHALLENGE_SOLVING
        in check_credential_readiness("ft", require_challenge_solving=True).missing
    )
    monkeypatch.setenv("NEWSCLIP_CHALLENGE_MODE", "auto")
    assert (
        LoginRequirement.CHALLENGE_SOLVING
        not in check_credential_readiness("ft", require_challenge_solving=True).missing
    )


def _result(action: KeeperAction, status: SessionStatus) -> KeeperResult:
    return KeeperResult(provider="ft", action=action, status=status)


def test_a_spent_budget_over_a_dead_session_pages() -> None:
    assert _result(KeeperAction.COOLDOWN, SessionStatus.COOLDOWN).needs_attention
    assert not _result(KeeperAction.COOLDOWN, SessionStatus.VERIFIED).needs_attention


class _CookieBrowser:
    def __init__(self, cookies: list[dict]) -> None:
        self._cookies = cookies

    def cookies(self) -> list[dict]:
        return list(self._cookies)

    def replace_cookies(self, cookies: list[dict]) -> None:
        self._cookies = list(cookies)


def _ft_adapter():
    from newsclip.challenge_resolver import ChallengeResolver
    from newsclip.providers.ft_auth import FTAcquisitionAdapter

    return FTAcquisitionAdapter(
        recipe=SimpleNamespace(  # type: ignore[arg-type]
            provider="ft",
            allowed_origins=frozenset({"https://accounts.ft.com"}),
            secret_ref="op://fixture/item",
        ),
        challenge_resolver=ChallengeResolver({}),
    )


def test_an_infrastructure_failure_restores_the_retired_cookies(monkeypatch) -> None:
    from newsclip.login import LoginInfrastructureError

    adapter = _ft_adapter()
    browser = _CookieBrowser(
        [{"name": "FTSession_s", "value": "old"}, {"name": "ft-affinity", "value": "a"}]
    )

    def fail(*_args, **_kwargs):
        browser.replace_cookies(
            [{"name": "ft-affinity", "value": "a"}]
        )  # what the clear leaves
        raise LoginInfrastructureError("relay down")

    monkeypatch.setattr(adapter, "_mint_credentials", fail)
    account = "default"
    with pytest.raises(AcquisitionFailure):
        adapter.mint_credentials(  # type: ignore[arg-type]
            browser, account_key=account, challenge_mode=ChallengeMode.AUTO
        )
    assert {cookie["name"] for cookie in browser.cookies()} == {
        "FTSession_s",
        "ft-affinity",
    }


def test_a_mint_that_received_new_cookies_keeps_them(monkeypatch) -> None:
    from newsclip.login import LoginInfrastructureError

    adapter = _ft_adapter()
    browser = _CookieBrowser([{"name": "FTSession_s", "value": "old"}])

    def half_fail(*_args, **_kwargs):
        browser.replace_cookies([{"name": "FTSession_s", "value": "new"}])
        raise LoginInfrastructureError("callback unconfirmed")

    monkeypatch.setattr(adapter, "_mint_credentials", half_fail)
    account = "default"
    with pytest.raises(AcquisitionFailure):
        adapter.mint_credentials(  # type: ignore[arg-type]
            browser, account_key=account, challenge_mode=ChallengeMode.AUTO
        )
    assert browser.cookies() == [{"name": "FTSession_s", "value": "new"}]


def test_lifetime_log_keeps_the_observed_range(tmp_path: Path) -> None:
    store = SessionLifetimeStore(tmp_path)
    store.record("ft", 3600.0)
    store.record("ft", 7200.0)
    summary = store.summary("ft")
    assert summary is not None
    assert summary.shortest_seconds == 3600.0
    assert summary.longest_seconds == 7200.0
    assert summary.samples == 2
