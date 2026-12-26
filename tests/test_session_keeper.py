"""Behavioural tests for the scheduled session keeper.

The keeper is the only unattended actor permitted to submit credentials, so
these tests pin the bounds rather than the happy path: what it refuses to
touch, when it may spend an attempt, and that a crashed attempt still counts.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from newsclip.acquisition import (
    AcquisitionEvidence,
    AcquisitionMode,
    ChallengeMode,
    CredentialAction,
    LoginResult,
)
from newsclip.errors import (
    OperatorActionRequiredError,
    PersistenceError,
    ProviderTransportError,
    SessionRequiredError,
)
from newsclip.keeper_outcomes import KeeperOutcome, KeeperOutcomeStore
from newsclip.models import (
    AccessState,
    LoginRequirement,
    ProviderReadiness,
    SessionHealth,
    SessionStatus,
)
from newsclip.provider_check import (
    ProviderCheckFailure,
    ProviderCheckObservation,
    ProviderCheckResult,
)
from newsclip.session_keeper import (
    CredentialBudget,
    KeeperAction,
    KeeperPolicy,
    KeeperResult,
    SessionKeeper,
)

NOW = datetime(2026, 7, 27, 12, tzinfo=UTC)


class FakeGuard:
    def __init__(
        self,
        hold: object | None = None,
        observation: ProviderCheckObservation | None = None,
    ) -> None:
        self.hold = hold
        self.observation = observation

    def peek(self, provider: str) -> object | None:
        del provider
        return self.hold

    def current_hold_health(self, provider: str):
        return None

    def last_check(self, provider: str) -> ProviderCheckObservation | None:
        del provider
        return self.observation

    def incident_canary_due_at(self, provider: str) -> datetime | None:
        del provider
        return getattr(self, "canary_due_at", None)


class FakeSessions:
    def __init__(
        self,
        *,
        status: SessionStatus = SessionStatus.VERIFIED,
        last_verified_at: datetime | None = NOW,
        retry_not_before: datetime | None = None,
        failure: Exception | None = None,
        needs_credentials: bool = False,
        renewed_status: SessionStatus = SessionStatus.VERIFIED,
        acquired_mode: AcquisitionMode = AcquisitionMode.CREDENTIAL_MINT,
        requires_session: bool = True,
        check_result: ProviderCheckResult | None = None,
    ) -> None:
        self.acquired_mode = acquired_mode
        self.status = status
        self.last_verified_at = last_verified_at
        self.retry_not_before = retry_not_before
        self.failure = failure
        self.needs_credentials = needs_credentials
        self.renewed_status = renewed_status
        self.logins: list[bool] = []
        self.challenge_modes: list[ChallengeMode] = []
        self.requires_session = requires_session
        self.check_result = check_result
        self.checks: list[str] = []

    def defense_pending(self, provider_key: str) -> bool:
        return False

    def defense_contained_until(self, provider_key: str) -> datetime | None:
        return None

    def requires_session_for_provider(self, provider_key: str) -> bool:
        del provider_key
        return self.requires_session

    def provider_check(self, provider_key: str) -> ProviderCheckResult:
        self.checks.append(provider_key)
        if self.check_result is None:
            raise AssertionError("provider_check called without a configured result")
        return self.check_result

    def session_status(self, provider_key: str) -> SessionHealth:
        return SessionHealth(
            provider=provider_key,
            account_key="default",
            status=self.status,
            last_verified_at=self.last_verified_at,
            retry_not_before=self.retry_not_before,
        )

    def login(
        self,
        provider_key: str,
        *,
        headless: bool = False,
        allow_credential_mint: bool = True,
        challenge_mode: ChallengeMode = ChallengeMode.DETECT_ONLY,
    ) -> object:
        del headless
        self.logins.append(allow_credential_mint)
        self.challenge_modes.append(challenge_mode)
        # Warm tiers exhausted: this is what acquisition reports when it would
        # have to submit credentials but was refused permission.
        if self.needs_credentials and not allow_credential_mint:
            raise SessionRequiredError("credential_mint_not_permitted")
        if self.failure is not None:
            raise self.failure
        self.status = self.renewed_status
        self.last_verified_at = NOW
        # A real login cannot reach the credential tier when it is refused.
        mode = (
            self.acquired_mode
            if allow_credential_mint
            else AcquisitionMode.ARTIFACT_REUSE
        )
        return LoginResult(
            health=self.session_status(provider_key),
            acquisition=AcquisitionEvidence(
                mode=mode,
                credential_action=(
                    CredentialAction.PASSWORD_SUBMIT
                    if mode is AcquisitionMode.CREDENTIAL_MINT
                    else CredentialAction.NONE
                ),
            ),
        )


def _keeper(
    tmp_path: Path,
    *,
    guard: FakeGuard | None = None,
    sessions: FakeSessions | None = None,
    readiness: ProviderReadiness | None = None,
    policy: KeeperPolicy | None = None,
    now: datetime = NOW,
    diagnostic_id: str | None = None,
    outcomes: KeeperOutcomeStore | None = None,
    transport_pins: object | None = None,
    http_challenges: object | None = None,
) -> tuple[SessionKeeper, FakeSessions, CredentialBudget]:
    resolved_sessions = sessions or FakeSessions()
    budget = CredentialBudget(tmp_path / "session-keeper", utc_now=lambda: now)
    keeper = SessionKeeper(
        guard=guard or FakeGuard(),
        sessions=resolved_sessions,
        budget=budget,
        readiness_probe=lambda provider: (
            readiness
            if readiness is not None
            else ProviderReadiness(provider=provider, missing=())
        ),
        policy=policy or KeeperPolicy(),
        utc_now=lambda: now,
        diagnostic_id=diagnostic_id,
        outcomes=outcomes,
        transport_pins=transport_pins,
        http_challenges=http_challenges,
    )
    return keeper, resolved_sessions, budget


def test_a_blocking_hold_provider_is_never_touched(tmp_path: Path) -> None:
    """Every hold class except the session-evidence ones stops the keeper dead.

    A bare object stands in for an unreadable/unknown hold: the gate fails
    closed, so a future hold kind is never mistaken for a renewable one.
    """

    from newsclip.provider_guard import GuardAction

    class _Hold:
        action = GuardAction.PROVIDER_HOLD

    for hold in (_Hold(), "held"):
        keeper, sessions, _ = _keeper(tmp_path, guard=FakeGuard(hold=hold))

        result = keeper.keep("ft", allow_credential_mint=True)

        assert result.action is KeeperAction.HELD
        assert result.needs_attention is True
        assert sessions.logins == []


def test_a_fresh_session_costs_no_provider_request(tmp_path: Path) -> None:
    keeper, sessions, _ = _keeper(tmp_path)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.FRESH
    assert result.usable is True
    assert sessions.logins == []


def test_renewal_failure_retains_incident_through_serving_success_and_pruning(
    tmp_path, monkeypatch
):
    from test_incidents import URL, _assessment, _fetch, _identity

    import newsclip.incidents as incidents
    from newsclip.composition import _protected_incidents
    from newsclip.defense import DefenseState
    from newsclip.errors import ProviderDefenseError
    from newsclip.incidents import IncidentStore
    from newsclip.keeper_outcomes import enrich_session_health
    from newsclip.timing import TimingOperation

    monkeypatch.setattr(incidents, "_MAX_INCIDENTS_PER_PROVIDER", 2)
    store = IncidentStore(
        tmp_path / "incidents",
        build_identity=_identity(),
        protected_incidents=lambda provider: _protected_incidents(
            tmp_path, provider, _identity()
        ),
    )
    capsule = store.record_assessed_retrieval(
        provider="ft",
        operation=TimingOperation.GET,
        fetch=_fetch(),
        assessment=_assessment(),
    )
    error = ProviderDefenseError("fixture challenge", provider="ft")
    error.incident_id = capsule.incident_id
    outcomes = KeeperOutcomeStore(tmp_path / "session-keeper", incident_root=store.root)
    keeper, sessions, _ = _keeper(
        tmp_path,
        sessions=FakeSessions(
            last_verified_at=NOW - timedelta(hours=48), failure=error
        ),
        outcomes=outcomes,
        diagnostic_id="cli-renewal-fixture",
    )
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.public_dict()["incident_id"] == capsule.incident_id
    assert result.next_action.value == "review_provider"
    assert sessions.logins == [False]
    assert not result.credential_attempt
    # An unrelated FULL serving read clears defense, not failed renewal proof.
    defense = DefenseState(tmp_path / "provider-defense", incident_root=store.root)
    defense.arm("ft", origin="retrieval")
    defense.attach_incident("ft", capsule.incident_id)
    defense.clear("ft")
    outcomes.record(
        KeeperResult(provider="ft", action=KeeperAction.FRESH), max_age_hours=12
    )
    for i in range(6):
        store.record_assessed_retrieval(
            provider="ft",
            operation=TimingOperation.GET,
            fetch=_fetch(url=URL + f"?new={i}"),
            assessment=_assessment(),
        )
    assert store.evidence_health(capsule.incident_id).status == "complete"
    health = enrich_session_health(
        sessions.session_status("ft"), outcomes.load("ft"), now=NOW
    )
    assert health.public_dict()["renewal_incident_id"] == capsule.incident_id
    assert health.public_dict()["renewal_diagnostic_id"] == "cli-renewal-fixture"
    outcomes.verified("ft")
    assert outcomes.load("ft").incident_id is None
    store.record_assessed_retrieval(
        provider="ft",
        operation=TimingOperation.GET,
        fetch=_fetch(url=URL + "?after-renewal"),
        assessment=_assessment(),
    )
    assert store.evidence_health(capsule.incident_id).status == "missing"


def test_article_only_canary_preserves_failed_session_renewal(tmp_path):
    from test_provider_guard import _check, _guard

    from newsclip.keeper_outcomes import enrich_session_health
    from newsclip.models import SessionDisposition

    outcomes = KeeperOutcomeStore(tmp_path / "session-keeper")
    incident_id = "incident-" + "a" * 24
    outcomes.record(
        KeeperResult(
            provider="ft",
            action=KeeperAction.RENEWAL_FAILED,
            reason_code="provider_defense",
            incident_id=incident_id,
        ),
        max_age_hours=12,
    )
    guard, _ = _guard(tmp_path)
    guard.run(
        "ft",
        lambda: _check(
            failure=ProviderCheckFailure.CONTENT_NOT_FULL,
            disposition=SessionDisposition.VERIFIED,
            incident_id="incident-" + "b" * 24,
        ),
    )
    sessions = FakeSessions(
        last_verified_at=NOW - timedelta(hours=48),
        check_result=_check(failure=None),
    )
    keeper, _, _ = _keeper(tmp_path, sessions=sessions, guard=guard, outcomes=outcomes)
    before = sessions.last_verified_at
    result = keeper.keep("ft", allow_credential_mint=False)
    assert result.action is KeeperAction.CHECKED
    assert sessions.logins == []
    assert sessions.last_verified_at == before
    assert sessions.checks == ["ft"]
    assert result.public_dict()["overall_state"] == "needs_attention"
    assert result.public_dict()["next_action"] == "review_provider"
    assert result.renewal_unresolved
    stored = outcomes.load("ft")
    assert stored.incident_id == incident_id
    assert stored.consecutive_renewal_failures == 1
    assert (
        enrich_session_health(
            sessions.session_status("ft"), stored, now=NOW
        ).last_renewal_error
        == "provider_defense"
    )


def test_a_stale_session_is_renewed_warm_when_mint_is_not_allowed(
    tmp_path: Path,
) -> None:
    sessions = FakeSessions(last_verified_at=NOW - timedelta(hours=48))
    keeper, sessions, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False)

    assert result.action is KeeperAction.RENEWED
    assert result.credential_attempt is False
    assert sessions.logins == [False]


def test_credentials_are_spent_only_where_the_host_can_finish_the_login(
    tmp_path: Path,
) -> None:
    """A missing solver escalates instead of burning an attempt."""

    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        needs_credentials=True,
    )
    keeper, sessions, budget = _keeper(
        tmp_path,
        sessions=sessions,
        readiness=ProviderReadiness(
            provider="ft",
            missing=(LoginRequirement.VISION_CLI,),
        ),
    )

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.credential_attempt is False
    assert sessions.logins == [False]
    assert budget.attempts_today("ft") == 0


def test_a_ready_host_spends_one_attempt_and_then_stops(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        needs_credentials=True,
    )
    keeper, sessions, budget = _keeper(tmp_path, sessions=sessions)
    renewed_attempts: list[bool] = []
    original_renewed = keeper._renewed

    def renewed(provider: str, *, credential_attempt: bool) -> KeeperResult:
        renewed_attempts.append(credential_attempt)
        return original_renewed(provider, credential_attempt=credential_attempt)

    monkeypatch.setattr(keeper, "_renewed", renewed)

    first = keeper.keep("ft", allow_credential_mint=True)
    sessions.status = SessionStatus.REQUIRED
    sessions.last_verified_at = None
    second = keeper.keep("ft", allow_credential_mint=True)

    assert first.action is KeeperAction.RENEWED
    assert first.credential_attempt is True
    assert renewed_attempts == [True]
    # The day's attempt is spent and the session is dead: the provider cannot
    # serve until the budget rolls, so the alert must not clear as if it had.
    assert second.action is KeeperAction.COOLDOWN
    assert second.reason_code == "credential_budget_spent"
    assert second.needs_attention is True
    assert second.credential_attempt is False
    assert budget.attempts_today("ft") == 1
    assert sessions.logins == [False, True, False]


def test_a_warm_renewal_spends_nothing(tmp_path: Path) -> None:
    """The budget counts submissions, so a warm repair costs it nothing."""

    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        acquired_mode=AcquisitionMode.PROFILE_REHYDRATE,
    )
    keeper, _, budget = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.RENEWED
    assert result.credential_attempt is False
    assert budget.attempts_today("ft") == 0


def test_the_budget_is_written_before_dispatch(tmp_path: Path) -> None:
    """A login that dies mid-flight must still consume its attempt."""

    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        needs_credentials=True,
        failure=RuntimeError("crashed after submitting"),
    )
    keeper, _, budget = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.RENEWAL_FAILED
    assert budget.attempts_today("ft") == 1


def test_a_terminal_login_verdict_escalates_rather_than_retrying(
    tmp_path: Path,
) -> None:
    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        needs_credentials=True,
        failure=OperatorActionRequiredError(
            "account_alert",
            provider="ft",
            reason_code="account_alert",
        ),
    )
    keeper, _, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.reason_code == "account_alert"
    assert result.needs_attention is True


def test_an_operator_action_status_is_not_retried(tmp_path: Path) -> None:
    sessions = FakeSessions(status=SessionStatus.OPERATOR_ACTION)
    keeper, sessions, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert sessions.logins == []


def test_an_unexpired_cooldown_is_left_alone(tmp_path: Path) -> None:
    sessions = FakeSessions(
        status=SessionStatus.COOLDOWN,
        retry_not_before=NOW + timedelta(minutes=10),
    )
    keeper, sessions, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.COOLDOWN
    assert sessions.logins == []


def test_attempts_outside_the_window_no_longer_count(tmp_path: Path) -> None:
    """Yesterday's attempt must not hold today's budget shut."""

    root = tmp_path / "session-keeper"
    yesterday = CredentialBudget(root, utc_now=lambda: NOW - timedelta(hours=48))
    yesterday.reserve("ft", limit=1)

    today = CredentialBudget(root, utc_now=lambda: NOW)

    assert yesterday.attempts_today("ft") == 1
    assert today.attempts_today("ft") == 0


def test_a_malformed_budget_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "session-keeper"
    root.mkdir(parents=True)
    (root / "ft.json").write_bytes(b"not-json")
    budget = CredentialBudget(root, utc_now=lambda: NOW)

    with pytest.raises(PersistenceError):
        budget.attempts_today("ft")


def test_a_budget_timestamp_without_timezone_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "session-keeper"
    root.mkdir(parents=True)
    (root / "ft.json").write_text('{"attempts": ["2026-07-30T11:00:00"]}')
    budget = CredentialBudget(root, utc_now=lambda: NOW)

    with pytest.raises(PersistenceError):
        budget.next_attempt_at("ft", limit=1)
    with pytest.raises(PersistenceError):
        budget.reserve("ft", limit=1)


def test_the_budget_file_is_private(tmp_path: Path) -> None:
    budget = CredentialBudget(tmp_path / "session-keeper", utc_now=lambda: NOW)
    budget.reserve("ft", limit=1)

    assert oct((budget.root / "ft.json").stat().st_mode & 0o777) == "0o600"
    assert oct(budget.root.stat().st_mode & 0o777) == "0o700"


def test_only_a_bounded_reason_code_reaches_the_scheduler_log(
    tmp_path: Path,
) -> None:
    """A provider message must not ride out on the keeper's result."""

    leak = "password=CORRECTHORSE from https://provider.test/login"
    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        failure=OperatorActionRequiredError(leak, provider="ft"),
    )
    keeper, _, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.reason_code is None
    assert "CORRECTHORSE" not in str(result.public_dict())


def test_local_infrastructure_failure_is_transient_not_an_escalation(
    tmp_path: Path,
) -> None:
    """A busy profile lease must not page a human."""

    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        failure=SessionRequiredError("profile_infrastructure"),
    )
    keeper, _, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.RENEWAL_FAILED
    assert result.reason_code == "profile_infrastructure"


def test_refusing_to_mint_asks_for_a_human_instead(tmp_path: Path) -> None:
    """Warm cannot repair it and credentials are not permitted here."""

    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        needs_credentials=True,
    )
    keeper, sessions, budget = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.reason_code == "credential_mint_not_permitted"
    assert sessions.logins == [False]
    assert budget.attempts_today("ft") == 0


class _CliKeeper:
    def __init__(self, action: KeeperAction) -> None:
        self.action = action

    def keep(
        self,
        provider: str,
        *,
        allow_credential_mint: bool,
        ignore_escalation: bool = False,
        recovery_only: bool = False,
        reconcile_failed_recovery: bool = False,
    ) -> object:
        del (
            allow_credential_mint,
            ignore_escalation,
            recovery_only,
            reconcile_failed_recovery,
        )
        from newsclip.session_keeper import KeeperResult

        return KeeperResult(provider=provider, action=self.action)


class _CliService:
    def __init__(self) -> None:
        self.closed = False

    def requires_browser_for_provider(self, provider: str) -> bool:
        del provider
        return False

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    ("action", "exit_code"),
    (
        (KeeperAction.FRESH, 0),
        (KeeperAction.RENEWED, 0),
        # A cooldown is the system waiting as designed, not a page-worthy
        # event; alerting on it would train an operator to ignore alerts.
        (KeeperAction.COOLDOWN, 0),
        (KeeperAction.HELD, 1),
        (KeeperAction.OPERATOR_ACTION_REQUIRED, 1),
        (KeeperAction.RENEWAL_FAILED, 1),
    ),
)
def test_keeper_cli_exits_nonzero_only_when_a_human_is_needed(
    monkeypatch: pytest.MonkeyPatch,
    action: KeeperAction,
    exit_code: int,
) -> None:
    from typer.testing import CliRunner

    from newsclip.cli import app

    service = _CliService()
    monkeypatch.setattr("newsclip.cli.build_auth_service", lambda: service)
    monkeypatch.setattr(
        "newsclip.cli.build_session_keeper",
        lambda sessions, policy=None: _CliKeeper(action),
    )

    invocation = CliRunner().invoke(app, ["auth", "keep", "ft", "--json"])

    assert invocation.exit_code == exit_code
    payload = json.loads(invocation.stdout)
    expected = {
        "provider": "ft",
        "action": action.value,
        "status": None,
        "stale": False,
        "credential_attempt": False,
        "reason_code": None,
        "diagnostic_id": None,
        "overall_state": "needs_attention"
        if exit_code
        else ("waiting" if action is KeeperAction.COOLDOWN else "healthy"),
    }
    # Outcomes needing a person also carry the call that fixes them, so the
    # alert built from this payload is actionable (R4). Healthy outcomes must
    # stay exactly as they were.
    if exit_code:
        assert payload.pop("next_action")
        assert payload.pop("repair_hint")
    assert payload == expected
    assert service.closed is True


def test_budget_writes_are_durable_across_power_loss(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A spent attempt must not be lost to an undurable rename."""

    import signin_window.state as private_state

    synced: list[Path] = []
    real_fsync = private_state.fsync_directory

    def observe(path: Path) -> None:
        synced.append(path)
        real_fsync(path)

    monkeypatch.setattr(private_state, "fsync_directory", observe)
    budget = CredentialBudget(tmp_path / "session-keeper", utc_now=lambda: NOW)
    budget.reserve("ft", limit=1)

    assert budget.root in synced


def test_a_concurrent_holder_blocks_the_budget_rather_than_racing(
    tmp_path: Path,
) -> None:
    from newsclip.private_state import exclusive_lock

    root = tmp_path / "session-keeper"
    budget = CredentialBudget(
        root,
        utc_now=lambda: NOW,
        lock_timeout_seconds=0.1,
    )

    with (
        exclusive_lock(root / "ft.lock", timeout_seconds=1),
        pytest.raises(PersistenceError),
    ):
        budget.reserve("ft", limit=1)


def test_two_keepers_cannot_both_spend_one_window(tmp_path: Path) -> None:
    """Deciding and recording must share a lock, or the budget means nothing."""

    root = tmp_path / "session-keeper"
    first = CredentialBudget(root, utc_now=lambda: NOW)
    second = CredentialBudget(root, utc_now=lambda: NOW + timedelta(seconds=1))

    assert first.reserve("ft", limit=1) is True
    assert second.reserve("ft", limit=1) is False
    assert first.attempts_today("ft") == 1


def _reserve_in_child(root: str, moment_offset: int, result) -> None:  # noqa: ANN001
    budget = CredentialBudget(
        Path(root),
        utc_now=lambda: NOW + timedelta(seconds=moment_offset),
        lock_timeout_seconds=5,
    )
    result.value = 1 if budget.reserve("ft", limit=1) else 0


def test_concurrent_processes_cannot_both_claim_one_attempt(tmp_path: Path) -> None:
    """The demonstrated race: both keepers observed an unspent window."""

    from multiprocessing import get_context

    context = get_context("fork")
    root = str(tmp_path / "session-keeper")
    outcomes = [context.Value("i", -1) for _ in range(2)]
    workers = [
        context.Process(target=_reserve_in_child, args=(root, index, outcome))
        for index, outcome in enumerate(outcomes)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=20)

    granted = [outcome.value for outcome in outcomes]
    assert sorted(granted) == [0, 1]
    assert CredentialBudget(Path(root), utc_now=lambda: NOW).attempts_today("ft") == 1


def test_lock_translates_only_its_own_failures(tmp_path: Path) -> None:
    """A caller's error must not be relabelled as a locking failure."""

    from newsclip.private_state import PrivateStateError, exclusive_lock

    sentinel = ValueError("caller failed")
    with (
        pytest.raises(ValueError) as raised,
        exclusive_lock(tmp_path / "state" / "ft.lock", timeout_seconds=1),
    ):
        raise sentinel

    assert raised.value is sentinel

    symlinked = tmp_path / "state" / "linked.lock"
    symlinked.parent.mkdir(parents=True, exist_ok=True)
    symlinked.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(PrivateStateError), exclusive_lock(symlinked, timeout_seconds=1):
        pass  # pragma: no cover - acquisition must fail first


def test_a_spent_budget_waits_while_an_unusable_host_escalates(
    tmp_path: Path,
) -> None:
    """Both refuse the login; only one of them is a person's problem."""

    def sessions() -> FakeSessions:
        return FakeSessions(
            status=SessionStatus.REQUIRED,
            last_verified_at=None,
            needs_credentials=True,
        )

    spent, _, _ = _keeper(
        tmp_path / "spent",
        sessions=sessions(),
        policy=KeeperPolicy(credential_attempts_per_day=0),
    )
    unusable, _, _ = _keeper(
        tmp_path / "unusable",
        sessions=sessions(),
        readiness=ProviderReadiness(
            provider="ft",
            missing=(LoginRequirement.OP_CLI,),
        ),
    )

    # Zero per day is an operator decision, not a wait for the window.
    spent_result = spent.keep("ft", allow_credential_mint=True)
    unusable_result = unusable.keep("ft", allow_credential_mint=True)

    assert spent_result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert spent_result.reason_code == "credential_mint_not_permitted"
    assert unusable_result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert unusable_result.reason_code == "credential_host_not_ready"


def test_upkeep_settles_instead_of_renewing_every_cycle(tmp_path: Path) -> None:
    """Renewal has to advance the clock it is judged by.

    Otherwise a proven session looks equally stale for ever and upkeep
    re-proves it on every cycle, contacting the provider without end.
    """

    import test_sessions as store_fixtures

    clock = {"now": store_fixtures.NOW}
    adapter = store_fixtures.FakeAdapter(profile=tmp_path / "profiles/ft/default")
    store = store_fixtures._store(
        tmp_path / "state",
        adapter=adapter,
        clock=lambda: clock["now"],
    )
    store.explicit_login("ft")

    class _NoHolds:
        def current_hold_health(self, provider: str):
            return None

        def peek(self, provider: str) -> None:
            del provider
            return None

    class _Store:
        def defense_pending(self, provider_key: str) -> bool:
            return False

        def requires_session_for_provider(self, provider_key: str) -> bool:
            del provider_key
            return True

        def provider_check(self, provider_key: str):  # noqa: ANN202
            raise AssertionError("a session provider must not be watched")

        def session_status(self, provider_key: str):  # noqa: ANN202
            return store.status(provider_key)

        def login(
            self,
            provider_key: str,
            *,
            headless: bool = False,
            allow_credential_mint: bool = True,
            challenge_mode: ChallengeMode = ChallengeMode.DETECT_ONLY,
        ):  # noqa: ANN202
            del headless
            acquired = store.explicit_login(
                provider_key,
                allow_credential_mint=allow_credential_mint,
                challenge_mode=challenge_mode,
            )
            return LoginResult(
                health=store.status(provider_key),
                acquisition=acquired.evidence,
            )

    keeper = SessionKeeper(
        guard=_NoHolds(),
        sessions=_Store(),
        budget=CredentialBudget(tmp_path / "budget", utc_now=lambda: clock["now"]),
        readiness_probe=lambda provider: ProviderReadiness(
            provider=provider, missing=()
        ),
        policy=KeeperPolicy(max_age_hours=12),
        utc_now=lambda: clock["now"],
    )

    clock["now"] = store_fixtures.NOW + timedelta(hours=24)
    first = keeper.keep("ft", allow_credential_mint=False)
    clock["now"] += timedelta(hours=1)
    second = keeper.keep("ft", allow_credential_mint=False)

    assert first.action is KeeperAction.RENEWED
    # An hour later the session is still fresh: no further provider contact.
    assert second.action is KeeperAction.FRESH


@pytest.mark.parametrize(
    ("failure", "expected"),
    (
        # Bloomberg's real shape: a bounded code the error already carries.
        (
            ProviderTransportError("paid_probe_transport_failure"),
            "paid_probe_transport_failure",
        ),
        # No specific code, but the shared classifier still names the class.
        (ProviderTransportError(""), "transport"),
        # Recognized by nothing: labelled rather than left empty.
        (RuntimeError("something nobody anticipated"), "unclassified_error"),
    ),
)
def test_every_failure_is_named(
    tmp_path: Path,
    failure: Exception,
    expected: str,
) -> None:
    """A null reason makes a classified failure look like an unknown one."""

    sessions = FakeSessions(
        status=SessionStatus.REQUIRED,
        last_verified_at=None,
        failure=failure,
    )
    keeper, _, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False)

    assert result.action is KeeperAction.RENEWAL_FAILED
    assert result.reason_code == expected


def test_a_failure_reports_where_the_session_ended_up(tmp_path: Path) -> None:
    """Acquisition can move a session on as it fails.

    Reproducing Bloomberg's shape against the real store drove it to a
    cooldown, while the read taken before the attempt still said verified.
    """

    class MovesWhileFailing(FakeSessions):
        def session_status(self, provider_key: str) -> SessionHealth:
            health = super().session_status(provider_key)
            # The first read is the one taken before the attempt.
            if self.logins:
                return health.model_copy(update={"status": SessionStatus.COOLDOWN})
            return health

    sessions = MovesWhileFailing(
        last_verified_at=NOW - timedelta(hours=48),
        failure=ProviderTransportError("paid_probe_transport_failure"),
    )
    keeper, sessions, _ = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False)

    assert result.action is KeeperAction.RENEWAL_FAILED
    assert result.status is SessionStatus.COOLDOWN


def test_results_carry_the_runs_evidence_reference(tmp_path: Path) -> None:
    """A named outcome with no way back to its trace is hard to diagnose."""

    keeper, _, _ = _keeper(tmp_path, diagnostic_id="cli-abc123")

    result = keeper.keep("ft", allow_credential_mint=False)

    assert result.diagnostic_id == "cli-abc123"
    assert result.public_dict()["diagnostic_id"] == "cli-abc123"


def _escalated_store(
    tmp_path: Path, *, canary_spent_at: datetime | None = None
) -> KeeperOutcomeStore:
    """An outcome history for `bloomberg` that has already escalated."""

    root = tmp_path / "session-keeper"
    root.mkdir(parents=True, exist_ok=True)
    payload = KeeperOutcome(
        provider="bloomberg",
        action="operator_action_required",
        reason_code="session_verification_unresolved",
        recorded_at=NOW,
        consecutive_renewal_failures=8,
        consecutive_inconclusive=3,
        last_escalation_canary_at=canary_spent_at,
        max_age_hours=12.0,
    )
    (root / "bloomberg.outcome.json").write_text(
        json.dumps(payload.model_dump(mode="json"), sort_keys=True)
    )
    return KeeperOutcomeStore(root, utc_now=lambda: NOW)


def _escalated(
    tmp_path: Path,
    *,
    guard: FakeGuard | None = None,
    sessions: FakeSessions | None = None,
    canary_spent_at: datetime | None = None,
) -> tuple[SessionKeeper, FakeSessions]:
    keeper, sessions, _ = _keeper(
        tmp_path,
        sessions=sessions or FakeSessions(last_verified_at=NOW - timedelta(days=2)),
        guard=guard,
        outcomes=_escalated_store(tmp_path, canary_spent_at=canary_spent_at),
    )
    return keeper, sessions


def test_a_scheduled_cycle_does_not_renew_an_escalated_provider(
    tmp_path: Path,
) -> None:
    """The escalation exists to stop hourly probes that resolve nothing.

    Without contradicting evidence — here the canary itself reports the
    session is not serving — the latch holds and no renewal runs.
    """

    keeper, sessions = _escalated(
        tmp_path,
        sessions=FakeSessions(
            last_verified_at=NOW - timedelta(days=2),
            check_result=_check(
                ok=False,
                failure=ProviderCheckFailure.CONTENT_NOT_FULL,
                provider="bloomberg",
            ),
        ),
    )

    result = keeper.keep("bloomberg", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.reason_code == "session_verification_unresolved"
    assert sessions.checks == ["bloomberg"]
    assert sessions.logins == []


def test_an_explicit_repair_may_ignore_the_escalation(tmp_path: Path) -> None:
    """A synthetic repaired cause can be verified by an explicit renewal."""

    keeper, sessions = _escalated(tmp_path)

    result = keeper.keep(
        "bloomberg", allow_credential_mint=True, ignore_escalation=True
    )

    assert result.action is KeeperAction.RENEWED
    assert sessions.logins != []


def test_ignoring_the_escalation_still_respects_a_blocking_hold(
    tmp_path: Path,
) -> None:
    """It relaxes one gate, not the brakes."""

    from newsclip.provider_guard import GuardAction

    class _Hold:
        action = GuardAction.PROVIDER_HOLD

    keeper, sessions = _escalated(tmp_path, guard=FakeGuard(hold=_Hold()))

    result = keeper.keep(
        "bloomberg", allow_credential_mint=True, ignore_escalation=True
    )

    assert result.action is KeeperAction.HELD
    assert sessions.logins == []


def test_contradicting_canary_evidence_lets_one_renewal_through_the_latch(
    tmp_path: Path,
) -> None:
    """A synthetic FULL canary admits one renewal under an entitlement latch.

    Success resets both streaks; failure retains the spent canary budget."""

    keeper, sessions = _escalated(
        tmp_path,
        sessions=FakeSessions(
            last_verified_at=NOW - timedelta(days=2),
            check_result=_check(ok=True, provider="bloomberg"),
        ),
    )

    result = keeper.keep("bloomberg", allow_credential_mint=True)

    assert result.action is KeeperAction.RENEWED
    assert sessions.checks == ["bloomberg"]
    assert sessions.logins != []
    recorded = KeeperOutcomeStore(
        tmp_path / "session-keeper", utc_now=lambda: NOW
    ).load("bloomberg")
    assert recorded is not None
    assert recorded.consecutive_renewal_failures == 0
    assert recorded.consecutive_inconclusive == 0
    # The renewal it admitted does not refund the spend.
    assert recorded.last_escalation_canary_at is not None


def test_the_escalation_canary_spends_once_per_day(tmp_path: Path) -> None:
    """A spent window escalates without any provider contact at all."""

    keeper, sessions = _escalated(
        tmp_path,
        sessions=FakeSessions(
            last_verified_at=NOW - timedelta(days=2),
            check_result=_check(ok=True, provider="bloomberg"),
        ),
        canary_spent_at=NOW - timedelta(hours=1),
    )

    result = keeper.keep("bloomberg", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.reason_code == "session_verification_unresolved"
    assert sessions.checks == []
    assert sessions.logins == []


def test_a_crashed_canary_keeps_the_latch_and_the_spend(tmp_path: Path) -> None:
    """The budget is recorded before dispatch, never after.

    A check that dies mid-flight may still have contacted the provider; an
    unconsumed spend would retry into the latch on the next cycle.
    """

    class CrashingCheck(FakeSessions):
        def provider_check(self, provider_key: str) -> ProviderCheckResult:
            self.checks.append(provider_key)
            raise ProviderTransportError("route_unreachable")

    keeper, sessions = _escalated(
        tmp_path,
        sessions=CrashingCheck(last_verified_at=NOW - timedelta(days=2)),
    )

    result = keeper.keep("bloomberg", allow_credential_mint=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert sessions.checks == ["bloomberg"]
    assert sessions.logins == []
    recorded = KeeperOutcomeStore(
        tmp_path / "session-keeper", utc_now=lambda: NOW
    ).load("bloomberg")
    assert recorded is not None
    assert recorded.last_escalation_canary_at == NOW


def _check(
    *,
    ok: bool,
    failure: ProviderCheckFailure | None = None,
    provider: str = "reuters",
) -> ProviderCheckResult:
    if ok:
        return ProviderCheckResult(
            provider=provider,
            ok=True,
            search_result_count=1,
            access_state=AccessState.FULL,
            reason="full_article_verified",
            identity_match=True,
            word_count=600,
        )
    return ProviderCheckResult(provider=provider, ok=False, failure=failure)


def test_a_sessionless_provider_is_watched_rather_than_renewed(
    tmp_path: Path,
) -> None:
    """A synthetic sessionless provider still participates in drift monitoring."""

    sessions = FakeSessions(requires_session=False, check_result=_check(ok=True))
    keeper, _sessions, budget = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("reuters", allow_credential_mint=True)

    assert result.action is KeeperAction.CHECKED
    assert result.usable is True
    assert result.needs_attention is False
    assert sessions.checks == ["reuters"]
    # Nothing was renewed, and no credential was spent on a provider that has
    # no credentials to spend.
    assert sessions.logins == []
    assert budget.attempts_today("reuters") == 0


def test_a_watched_provider_that_stops_serving_asks_for_a_person(
    tmp_path: Path,
) -> None:
    sessions = FakeSessions(
        requires_session=False,
        check_result=_check(ok=False, failure=ProviderCheckFailure.CONTENT_NOT_FULL),
    )
    keeper, _sessions, _budget = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("reuters", allow_credential_mint=True)

    assert result.action is KeeperAction.CHECK_FAILED
    assert result.usable is False
    assert result.needs_attention is True
    assert result.reason_code == "content_not_full"
    hint = result.repair_hint
    assert hint is not None
    # The usual session repairs do not apply and would send the reader in a
    # circle; what drifted is the transport.
    assert "re-characterize" in hint
    assert "do not retry blindly" in hint
    assert "auth login" not in hint


def test_a_contained_provider_is_not_paged_for(tmp_path: Path) -> None:
    """Containment is the system waiting exactly as designed.

    `provider_check` gates on the defense record and never contacts a
    contained provider, so a watch cannot feed the edge it is watching. It
    must not page either: alerting on a working cooldown trains the reader to
    ignore the alerts that matter.
    """

    sessions = FakeSessions(
        requires_session=False,
        check_result=_check(ok=False, failure=ProviderCheckFailure.PROVIDER_DEFENSE),
    )
    keeper, _sessions, _budget = _keeper(tmp_path, sessions=sessions)

    result = keeper.keep("reuters", allow_credential_mint=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.needs_attention is False
    assert result.repair_hint is None


def test_a_hold_still_stops_a_watch(tmp_path: Path) -> None:
    """A sessionless provider gets no exemption from the repository's brake."""

    from newsclip.provider_guard import GuardAction

    class _Hold:
        action = GuardAction.PROVIDER_HOLD

    sessions = FakeSessions(requires_session=False, check_result=_check(ok=True))
    keeper, _sessions, _budget = _keeper(
        tmp_path,
        guard=FakeGuard(hold=_Hold()),
        sessions=sessions,
    )

    result = keeper.keep("reuters", allow_credential_mint=True)

    assert result.action is KeeperAction.HELD
    assert sessions.checks == []


def test_watch_drips_one_candidate_beside_the_check(tmp_path: Path) -> None:
    """R8: the drip rides the cycle that already runs, once per cycle."""

    dripped: list[str] = []

    class _Drip:
        def drip(self, provider: str) -> object:
            dripped.append(provider)
            return None

    keeper, sessions, _budget = _keeper(
        tmp_path,
        sessions=FakeSessions(requires_session=False, check_result=_check(ok=True)),
        transport_pins=_Drip(),
    )

    result = keeper.keep("reuters", allow_credential_mint=False)

    assert result.action is KeeperAction.CHECKED
    assert dripped == ["reuters"]
    assert sessions.checks == ["reuters"]


def test_a_failing_drip_never_changes_the_watch_verdict(tmp_path: Path) -> None:
    """The drip heals the fast path; the watch reports whether it serves."""

    class _BrokenDrip:
        def drip(self, provider: str) -> object:
            raise RuntimeError("pin state exploded")

    keeper, _sessions, _budget = _keeper(
        tmp_path,
        sessions=FakeSessions(requires_session=False, check_result=_check(ok=True)),
        transport_pins=_BrokenDrip(),
    )

    result = keeper.keep("reuters", allow_credential_mint=False)

    assert result.action is KeeperAction.CHECKED
    assert result.needs_attention is False


def test_watch_without_a_drip_behaves_exactly_as_before(tmp_path: Path) -> None:
    keeper, sessions, _budget = _keeper(
        tmp_path,
        sessions=FakeSessions(requires_session=False, check_result=_check(ok=True)),
    )

    assert keeper.keep("reuters", allow_credential_mint=False).action is (
        KeeperAction.CHECKED
    )
    assert sessions.checks == ["reuters"]


def test_keeper_supplies_approved_challenge_mode_to_both_acquisition_tiers(tmp_path):
    sessions = FakeSessions(needs_credentials=True, status=SessionStatus.REQUIRED)
    keeper, _, _ = _keeper(tmp_path, sessions=sessions)
    keeper.keep("ft", allow_credential_mint=True)
    assert sessions.logins == [False, True]
    assert sessions.challenge_modes == [ChallengeMode.AUTO, ChallengeMode.AUTO]


def test_keeper_honors_detect_only_for_both_acquisition_tiers(tmp_path):
    sessions = FakeSessions(needs_credentials=True, status=SessionStatus.REQUIRED)
    keeper, _, _ = _keeper(tmp_path, sessions=sessions)
    keeper._challenge_mode = ChallengeMode.DETECT_ONLY
    keeper.keep("ft", allow_credential_mint=True)
    assert sessions.challenge_modes == [
        ChallengeMode.DETECT_ONLY,
        ChallengeMode.DETECT_ONLY,
    ]


class RecoverySessions(FakeSessions):
    def __init__(self, *, article_failure=None, **kwargs):
        super().__init__(**kwargs)
        from uuid import uuid4

        self.generation = uuid4()
        self.article_failure = article_failure
        self.article_checks = []
        self.session_checks = []
        self.contained_until = None

    def recovery_generation(self, provider):
        return self.generation

    def defense_contained_until(self, provider):
        return self.contained_until

    def verify_recovery_session(self, provider):
        self.session_checks.append(provider)

    def validate_recovery_url(self, provider, url):
        assert url.startswith("https://www.ft.com/content/")

    def verify_recovery_article(self, provider, url):
        self.article_checks.append(url)
        if self.article_failure:
            raise self.article_failure


def _recovery_keeper(tmp_path, sessions=None, *, session_required=False):
    from newsclip.recovery import RecoveryStore

    sessions = sessions or RecoverySessions()
    store = RecoveryStore(tmp_path / "recovery", utc_now=lambda: NOW)
    keeper, _, budget = _keeper(tmp_path, sessions=sessions)
    keeper._recovery_store = store
    record = store.request(
        "ft",
        generation_id=sessions.generation,
        session_required=session_required,
        url="https://www.ft.com/content/fixture",
        incident_id=None,
        diagnostic_id="mcp-first",
    )
    return keeper, sessions, store, record, budget


def test_pending_failure_overrides_age_and_verifies_exact_article(tmp_path):
    keeper, sessions, store, record, budget = _recovery_keeper(tmp_path)
    result = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert result.action is KeeperAction.CHECKED
    assert sessions.logins == []
    assert sessions.article_checks == [str(record.url)]
    assert not result.recovery.session_verified
    assert result.recovery.article_verified
    assert budget.attempts_today("ft") == 0
    assert (
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True).action
        is KeeperAction.IDLE
    )
    assert sessions.logins == []


def test_broken_article_cannot_loop_login(tmp_path):
    from newsclip.errors import ContentNotFullError

    keeper, sessions, store, record, _ = _recovery_keeper(
        tmp_path,
        RecoverySessions(article_failure=ContentNotFullError("paywall_teaser")),
    )
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.CHECK_FAILED
    assert not result.recovery.session_verified
    assert not result.recovery.article_verified
    for _ in range(3):
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert sessions.logins == []
    assert len(sessions.article_checks) == 1


def test_ops_heal_rechecks_failed_url_once_after_new_full_guard_proof(tmp_path):
    from newsclip.errors import ContentNotFullError

    keeper, sessions, store, record, budget = _recovery_keeper(
        tmp_path,
        RecoverySessions(article_failure=ContentNotFullError("paywall_teaser")),
    )
    failed = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert failed.recovery.status.value == "failed"
    assert sessions.article_checks == [str(record.url)]

    store._now = lambda: NOW + timedelta(minutes=20)
    keeper._utc_now = store._now
    keeper._guard = FakeGuard(
        observation=ProviderCheckObservation(
            provider="ft",
            checked_at=NOW + timedelta(minutes=20),
            check=_check(ok=True, provider="ft"),
        )
    )
    sessions.article_failure = None

    # Inspection is read-only; either the next scheduled owner or a manual
    # heal can consume this proof, with the same single reservation.
    inspected = keeper.inspect_recovery("ft")
    assert inspected.overall_state.value == "waiting"
    assert sessions.article_checks == [str(record.url)]

    healed = keeper.keep(
        "ft",
        allow_credential_mint=True,
        reconcile_failed_recovery=True,
    )
    assert healed.action is KeeperAction.CHECKED
    assert healed.recovery.article_verified
    assert healed.overall_state.value == "healthy"
    assert sessions.logins == []
    assert sessions.article_checks == [str(record.url), str(record.url)]
    assert store.load("ft").last_reconciliation_check_at == NOW + timedelta(minutes=20)
    assert budget.attempts_today("ft") == 0

    keeper.keep(
        "ft",
        allow_credential_mint=True,
        reconcile_failed_recovery=True,
    )
    assert sessions.article_checks == [str(record.url), str(record.url)]


def test_hourly_freshness_cannot_hide_unresolved_article_recovery(tmp_path):
    from newsclip.errors import ContentNotFullError

    keeper, sessions, store, _, _ = _recovery_keeper(
        tmp_path,
        RecoverySessions(article_failure=ContentNotFullError("paywall_teaser")),
    )
    failure = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    following = keeper.keep("ft", allow_credential_mint=True)
    assert following.action is KeeperAction.FRESH
    assert not following.needs_attention
    assert following.overall_state.value == "waiting"
    assert following.automatic_recovery_action == "wait_for_provider_check"
    assert following.recovery == failure.recovery
    assert "article" in following.repair_hint
    assert sessions.logins == []

    store.article_verified("ft", "https://www.ft.com/content/fixture", verified_at=NOW)
    settled = keeper.keep("ft", allow_credential_mint=True)
    assert not settled.needs_attention


def test_successful_serving_between_read_and_claim_is_not_a_failed_login(
    tmp_path, monkeypatch
):
    keeper, sessions, store, record, _ = _recovery_keeper(tmp_path)
    claim = store.claim

    def after_serving(provider, diagnostic_id):
        store.article_verified(provider, str(record.url), verified_at=NOW)
        return claim(provider, diagnostic_id)

    monkeypatch.setattr(store, "claim", after_serving)
    result = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert result.action is KeeperAction.CHECKED
    assert result.recovery.article_verified
    assert not result.needs_attention
    assert sessions.logins == []


def test_hourly_cli_reports_waiting_for_automatic_proof_without_hiding_failure(
    tmp_path, monkeypatch
):
    from typer.testing import CliRunner

    from newsclip.cli import app
    from newsclip.errors import ContentNotFullError

    keeper, _, store, record, _ = _recovery_keeper(
        tmp_path,
        RecoverySessions(article_failure=ContentNotFullError("paywall_teaser")),
    )
    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    monkeypatch.setattr("newsclip.cli.build_auth_service", _CliService)
    monkeypatch.setattr(
        "newsclip.cli.build_session_keeper", lambda *args, **kwargs: keeper
    )
    invocation = CliRunner().invoke(app, ["auth", "keep", "ft", "--json"])
    assert invocation.exit_code == 0
    payload = json.loads(invocation.stdout)
    assert payload["action"] == "fresh"
    assert payload["recovery"]["request_id"] == record.health.request_id
    assert payload["recovery"]["status"] == "failed"
    assert payload["overall_state"] == "waiting"
    assert payload["automatic_recovery_action"] == "wait_for_provider_check"
    assert "article" in payload["repair_hint"]


@pytest.mark.parametrize("deferred", [False, True])
def test_pending_recovery_preserves_scheduled_incident_canary(tmp_path, deferred):
    from types import SimpleNamespace

    from newsclip.provider_guard import GuardAction

    keeper, sessions, store, _, _ = _recovery_keeper(tmp_path)
    canaries = []

    class Guard(FakeGuard):
        def run_incident_review_canary(self, provider, check):
            canaries.append(provider)
            return SimpleNamespace(action=GuardAction.INCIDENT_REVIEW_REQUIRED)

    keeper._guard = Guard(SimpleNamespace(action=GuardAction.INCIDENT_REVIEW_REQUIRED))
    if deferred:
        store.defer("ft", until=NOW + timedelta(hours=1), reason="provider_held")
    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert canaries == []
    keeper.keep("ft", allow_credential_mint=True)
    assert canaries == ["ft"]
    assert store.load("ft").health.attempts == 0
    assert sessions.logins == []


@pytest.mark.parametrize("recovery_only", [True, False])
def test_contended_guard_is_busy_not_a_recovery_worker_failure(tmp_path, recovery_only):
    """A guarded check in flight owns the guard lock; that is contention.

    Surfacing it as persistence made the watcher settle the request as
    ``recovery_worker_failed`` and park article recovery for review.
    """
    from newsclip.models import RecoveryStatus
    from newsclip.provider_guard import ProviderGuardBusyError

    keeper, sessions, store, _, budget = _recovery_keeper(tmp_path)

    class ContendedGuard(FakeGuard):
        def peek(self, provider):
            raise ProviderGuardBusyError("provider guard check is already running")

    keeper._guard = ContendedGuard()

    result = keeper.keep("ft", allow_credential_mint=True, recovery_only=recovery_only)

    assert result.action is KeeperAction.BUSY
    assert result.public_dict()["action"] == "busy"
    record = store.load("ft")
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.attempts == 0
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0


@pytest.mark.parametrize(
    ("action", "canary_due_at", "expected"),
    [
        ("provider_hold", None, NOW + timedelta(hours=1)),
        ("operator_action", None, NOW + timedelta(hours=1)),
        ("incident_review_required", None, NOW + timedelta(hours=1)),
        (
            "incident_review_required",
            NOW + timedelta(minutes=30),
            NOW + timedelta(hours=1),
        ),
        (
            "incident_review_required",
            NOW + timedelta(hours=20),
            NOW + timedelta(hours=20),
        ),
    ],
)
def test_held_recovery_waits_for_the_event_that_could_clear_the_hold(
    tmp_path, action, canary_due_at, expected
):
    """Synthetic held recovery waits for an event that can clear the hold.

    The next attempt is deferred by at least one keeper cycle and respects the
    next permitted incident-review canary, without spending an attempt."""
    from types import SimpleNamespace

    from newsclip.provider_guard import GuardAction

    keeper, sessions, store, _, _ = _recovery_keeper(tmp_path)
    guard = FakeGuard(SimpleNamespace(action=GuardAction(action)))
    guard.canary_due_at = canary_due_at
    keeper._guard = guard

    result = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)

    assert result.action is KeeperAction.HELD
    record = store.load("ft")
    assert record.health.reason == "provider_held"
    assert record.health.next_attempt_at == expected
    assert record.health.attempts == 0
    assert sessions.logins == []


def test_scheduled_cycle_releases_a_hold_deferral_once_the_hold_is_gone(tmp_path):
    from types import SimpleNamespace

    from newsclip.provider_guard import GuardAction

    keeper, sessions, store, record, _ = _recovery_keeper(tmp_path)
    keeper._guard = FakeGuard(SimpleNamespace(action=GuardAction.OPERATOR_ACTION))
    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert store.load("ft").health.next_attempt_at == NOW + timedelta(hours=1)

    # Still held: the scheduled cycle keeps the deferral and claims nothing.
    held = keeper.keep("ft", allow_credential_mint=True)
    assert held.action is KeeperAction.COOLDOWN
    assert store.load("ft").health.next_attempt_at == NOW + timedelta(hours=1)
    assert store.load("ft").health.attempts == 0

    # The watcher does not shortcut the deferral on its own.
    keeper._guard = FakeGuard()
    waiting = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert waiting.action is KeeperAction.COOLDOWN
    assert store.load("ft").health.attempts == 0

    # Acknowledged: the next scheduled cycle recovers without waiting it out.
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.CHECKED
    assert sessions.article_checks == [str(record.url)]
    assert store.load("ft").health.attempts == 1


def test_interrupted_dispatch_only_reconciles_existing_session(tmp_path):
    keeper, sessions, store, record, budget = _recovery_keeper(tmp_path)
    store.claim("ft", "cli-interrupted")
    result = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert result.recovery.article_verified
    assert sessions.logins == []
    assert sessions.session_checks == []
    assert len(sessions.article_checks) == 1
    assert budget.attempts_today("ft") == 0
    assert store.load("ft").health.attempts == 1


def test_stale_generation_failure_never_renews_newer_generation(tmp_path):
    from uuid import uuid4

    keeper, sessions, _, _, _ = _recovery_keeper(tmp_path)
    sessions.generation = uuid4()
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.recovery.article_verified
    assert sessions.logins == []
    assert sessions.session_checks == []
    assert len(sessions.article_checks) == 1


def test_defense_cooldown_precedes_recovery_claim(tmp_path):
    keeper, sessions, store, _, _ = _recovery_keeper(tmp_path)
    sessions.contained_until = NOW + timedelta(hours=1)
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.COOLDOWN
    assert store.load("ft").health.attempts == 0
    assert store.load("ft").health.next_attempt_at == sessions.contained_until
    assert sessions.logins == []
    assert sessions.article_checks == []


def test_provider_operation_lock_prevents_ops_and_keeper_duplicate(tmp_path):
    keeper, sessions, store, record, budget = _recovery_keeper(tmp_path)
    attempts_before = budget.attempts_today("ft")
    with store.operation("ft"):
        result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.BUSY
    assert sessions.logins == []
    assert sessions.article_checks == []
    assert sessions.checks == []
    assert store.load("ft") == record
    assert budget.attempts_today("ft") == attempts_before


def test_renamed_contention_preserves_keeper_budgets(tmp_path, monkeypatch):
    from contextlib import contextmanager

    from newsclip.private_state import PrivateStateBusyError

    keeper, sessions, store, record, budget = _recovery_keeper(tmp_path)
    assert budget.reserve("ft", limit=2)
    attempts_before = budget.attempts_today("ft")

    @contextmanager
    def busy(*args, **kwargs):
        raise PrivateStateBusyError("operation already owned")
        yield  # pragma: no cover

    with monkeypatch.context() as patch:
        patch.setattr("newsclip.recovery.exclusive_lock", busy)
        result = keeper.keep("ft", allow_credential_mint=True)

    assert result.action is KeeperAction.BUSY
    assert not result.credential_attempt
    assert sessions.logins == []
    assert sessions.article_checks == []
    assert sessions.checks == []
    assert store.load("ft") == record
    assert budget.attempts_today("ft") == attempts_before == 1


def test_inconclusive_recovery_cannot_authorize_credentials(tmp_path):
    from newsclip.errors import ContentNotFullError

    keeper, sessions, _, _, budget = _recovery_keeper(
        tmp_path,
        RecoverySessions(
            needs_credentials=True,
            article_failure=ContentNotFullError("paywall_teaser"),
        ),
    )
    result = keeper.keep("ft", allow_credential_mint=True)
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0
    assert result.recovery.article_verified is False


def test_proven_session_loss_uses_existing_credential_budget(tmp_path):
    keeper, sessions, _, _, budget = _recovery_keeper(
        tmp_path, RecoverySessions(needs_credentials=True), session_required=True
    )
    result = keeper.keep("ft", allow_credential_mint=True)
    assert sessions.logins == [False, True]
    assert budget.attempts_today("ft") == 1
    assert result.recovery.article_verified
    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert sessions.logins == [False, True]


def test_retrieval_defense_never_enters_login_even_with_credential_authority(tmp_path):
    sessions = FakeSessions(last_verified_at=NOW - timedelta(days=2))
    sessions.defense_pending = lambda provider: True
    sessions.check_result = ProviderCheckResult(
        provider="ft",
        ok=False,
        failure=ProviderCheckFailure.PROVIDER_DEFENSE,
        defense_observation="suppressed",
        defense_retry_after_seconds=1200,
    )
    from test_provider_guard import _guard

    keeper, _, _budget = _keeper(tmp_path, sessions=sessions, guard=_guard(tmp_path)[0])
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.COOLDOWN
    assert sessions.logins == []
    assert sessions.checks == ["ft"]


@pytest.mark.parametrize("needs_credentials", [False, True])
def test_expired_authority_during_defense_has_a_bounded_renewal_exit(
    tmp_path, needs_credentials
):
    from contextlib import contextmanager

    from test_provider_guard import _check, _guard

    from newsclip.defense import BASE_COOLDOWN_SECONDS, DefenseState
    from newsclip.errors import ProviderDefenseError

    clock = [NOW]
    defense = DefenseState(tmp_path / "provider-defense", utc_now=lambda: clock[0])
    defense.arm("ft", origin="retrieval")
    guard, _ = _guard(tmp_path)
    guard.run("ft", lambda: _check(failure=ProviderCheckFailure.SESSION_REQUIRED))
    sessions = FakeSessions(
        last_verified_at=NOW - timedelta(days=2), needs_credentials=needs_credentials
    )
    sessions.defense_pending = lambda provider: defense.status(provider) is not None
    scopes = []

    @contextmanager
    def recovery_scope(provider):
        with defense.probe(provider) as decision:
            if not decision.allowed:
                raise ProviderDefenseError(
                    "cooldown",
                    provider=provider,
                    retry_after_seconds=decision.retry_after_seconds,
                )
            scopes.append(provider)
            yield

    sessions.session_recovery_scope = recovery_scope
    original_login = sessions.login

    def verified_login(*args, **kwargs):
        hold_id = guard.session_evidence_target("ft")
        result = original_login(*args, **kwargs)
        guard.clear_session_evidence("ft", hold_id=hold_id)
        return result

    def full_proof(provider):
        # The real service enters the same scope for the post-renewal check.
        with defense.probe(provider) as nested:
            assert nested.allowed
            defense.clear(provider)
            sessions.checks.append(provider)
            return _check(failure=None)

    sessions.login = verified_login
    sessions.provider_check = full_proof
    keeper, _, budget = _keeper(tmp_path, sessions=sessions, guard=guard)
    assert keeper.keep("ft", allow_credential_mint=True).action is KeeperAction.COOLDOWN
    assert sessions.logins == [] and scopes == []
    clock[0] += timedelta(seconds=BASE_COOLDOWN_SECONDS + 1)
    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.RENEWED
    assert sessions.logins == ([False, True] if needs_credentials else [False])
    assert scopes == ["ft"]
    # Only the additional FULL article check clears the original defense.
    assert sessions.checks == ["ft"]
    assert defense.status("ft") is None
    assert guard.peek("ft") is None
    assert keeper.keep("ft", allow_credential_mint=True).action is KeeperAction.FRESH
    assert scopes == ["ft"]
    assert budget.attempts_today("ft") == int(needs_credentials)


def test_defense_overlap_cannot_upgrade_a_warm_only_serving_recovery(tmp_path):
    from contextlib import nullcontext

    from test_provider_guard import _check, _guard

    from newsclip.errors import ContentNotFullError
    from newsclip.models import RecoveryStatus

    sessions = RecoverySessions(
        needs_credentials=True, article_failure=ContentNotFullError("paywall_teaser")
    )
    keeper, _, store, _, budget = _recovery_keeper(tmp_path, sessions=sessions)
    guard, _ = _guard(tmp_path)
    guard.run("ft", lambda: _check(failure=ProviderCheckFailure.SESSION_REQUIRED))
    keeper._guard = guard
    sessions.defense_pending = lambda provider: True
    sessions.session_recovery_scope = lambda provider: nullcontext()
    result = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert result.action is KeeperAction.CHECK_FAILED
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0
    assert store.load("ft").health.status is RecoveryStatus.FAILED


def test_article_only_recovery_preserves_failed_renewal_notification(tmp_path):
    keeper, sessions, _, _, _ = _recovery_keeper(tmp_path)
    outcomes = KeeperOutcomeStore(tmp_path / "session-keeper")
    keeper._outcomes = outcomes
    outcomes.record(
        KeeperResult(
            provider="ft",
            action=KeeperAction.RENEWAL_FAILED,
            reason_code="provider_defense",
            incident_id="incident-" + "a" * 24,
        ),
        max_age_hours=12,
    )
    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert result.action is KeeperAction.CHECKED
    assert result.recovery.article_verified
    assert not result.recovery.session_verified
    assert sessions.logins == []
    assert result.needs_attention and result.renewal_unresolved
    assert outcomes.load("ft").consecutive_renewal_failures == 1


def test_renewal_without_verified_authority_remains_a_failure(tmp_path):
    outcomes = KeeperOutcomeStore(tmp_path / "session-keeper")
    sessions = FakeSessions(
        last_verified_at=NOW - timedelta(hours=48),
        renewed_status=SessionStatus.REQUIRED,
    )
    keeper, _, _ = _keeper(tmp_path, sessions=sessions, outcomes=outcomes)
    result = keeper.keep("ft", allow_credential_mint=False)
    assert result.action is KeeperAction.RENEWAL_FAILED
    assert result.needs_attention
    assert outcomes.load("ft").consecutive_renewal_failures == 1
    assert not result.credential_attempt


def test_completed_recovery_does_not_hide_current_hold_or_touch_its_budget(tmp_path):
    from test_provider_guard import _guard_with_clock, _open_incident_hold

    keeper, sessions, recovery_store, _, budget = _recovery_keeper(tmp_path)
    completed = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert completed.recovery.status == "succeeded"
    guard, guard_store, clock = _guard_with_clock(tmp_path / "guard")
    held = _open_incident_hold(guard)
    keeper._guard = guard
    before = {p.name: p.read_bytes() for p in guard_store.root.glob("*.json")}
    inspected = keeper.inspect_recovery("ft")
    payload = inspected.public_dict()
    assert payload["recovery"]["status"] == "succeeded"
    assert payload["current_hold"]["hold_id"] == held.hold_id
    assert payload["current_hold"]["incident_id"] == held.incident_id
    assert payload["current_hold"]["held_operation"] == "provider_check"
    assert payload["current_hold"]["last_canary_at"] is None
    assert inspected.current_hold.next_eligible_canary_at == clock["now"]
    assert sessions.article_checks == ["https://www.ft.com/content/fixture"]
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0
    assert before == {p.name: p.read_bytes() for p in guard_store.root.glob("*.json")}
    assert recovery_store.load("ft").health.status == "succeeded"


@pytest.mark.parametrize(
    "blocker", ["connection_interactive", "connection_disconnected"]
)
@pytest.mark.parametrize(
    "path", ["keep_incident", "keep_defense", "recover_incident", "recover_defense"]
)
def test_canaries_pause_under_connection_blocker_without_provider_io(
    tmp_path, blocker: str, path: str
):
    from types import SimpleNamespace

    from newsclip.models import RecoveryStatus
    from newsclip.provider_guard import GuardAction

    canaries: list[str] = []
    checks: list[str] = []

    class RecordingGuard(FakeGuard):
        def run_incident_review_canary(self, provider, check):
            canaries.append(provider)
            check()
            return SimpleNamespace(action=GuardAction.HEALTHY)

    if path.startswith("recover_"):
        keeper, sessions, store, _, budget = _recovery_keeper(tmp_path)
    else:
        sessions = FakeSessions(status=SessionStatus.OPERATOR_ACTION)
        keeper, _, budget = _keeper(tmp_path, sessions=sessions)
        store = None

    sessions.session_status = lambda provider_key: SessionHealth(
        provider=provider_key,
        account_key="default",
        status=SessionStatus.OPERATOR_ACTION,
        failure_reason_code=blocker,
    )
    sessions.defense_pending = lambda provider_key: path.endswith("_defense")

    original_check = sessions.provider_check

    def recording_check(provider: str):
        checks.append(provider)
        return original_check(provider)

    sessions.provider_check = recording_check
    hold = (
        SimpleNamespace(action=GuardAction.INCIDENT_REVIEW_REQUIRED)
        if path.endswith("_incident")
        else None
    )
    keeper._guard = RecordingGuard(hold)

    result = keeper.keep("ft", allow_credential_mint=True)

    if path.startswith("recover_") and blocker == "connection_interactive":
        assert result.action is KeeperAction.COOLDOWN
        assert result.needs_attention is False
    else:
        assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
        assert result.status is SessionStatus.OPERATOR_ACTION
    assert result.reason_code == blocker
    assert canaries == []
    assert checks == []
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0
    assert keeper._guard.peek("ft") is hold
    if store is not None:
        record = store.load("ft")
        assert record.health.status is RecoveryStatus.PENDING
        assert record.health.attempts == 0
        if blocker == "connection_interactive":
            assert record.health.next_attempt_at is not None
            assert record.health.next_attempt_at > NOW


def test_session_required_false_recovery_under_defense_shares_probe_scope(tmp_path):
    from contextlib import contextmanager

    from test_provider_guard import _check, _guard

    from newsclip.defense import BASE_COOLDOWN_SECONDS, DefenseState
    from newsclip.errors import ProviderDefenseError, SessionRequiredError

    clock = [NOW]
    defense = DefenseState(tmp_path / "provider-defense", utc_now=lambda: clock[0])
    defense.arm("ft", origin="retrieval")
    clock[0] += timedelta(seconds=BASE_COOLDOWN_SECONDS + 1)

    guard, _ = _guard(tmp_path)
    guard.run("ft", lambda: _check(failure=ProviderCheckFailure.SESSION_REQUIRED))

    sessions = RecoverySessions(needs_credentials=False)
    sessions.defense_pending = lambda provider: defense.status(provider) is not None
    sessions.defense_contained_until = lambda provider: (
        status.active_until
        if (status := defense.status(provider)) is not None
        and status.active_until > clock[0]
        else None
    )
    scopes: list[str] = []

    @contextmanager
    def recovery_scope(provider):
        with defense.probe(provider) as decision:
            if not decision.allowed:
                raise ProviderDefenseError(
                    "cooldown",
                    provider=provider,
                    retry_after_seconds=decision.retry_after_seconds,
                )
            scopes.append(provider)
            yield

    sessions.session_recovery_scope = recovery_scope
    article_calls = 0

    def verify_article(provider, url):
        nonlocal article_calls
        article_calls += 1
        with defense.probe(provider) as decision:
            if not decision.allowed:
                raise ProviderDefenseError(
                    "cooldown",
                    provider=provider,
                    retry_after_seconds=decision.retry_after_seconds,
                )
            sessions.article_checks.append(url)
            if article_calls == 1:
                raise SessionRequiredError("login_required")

    original_login = sessions.login

    def verified_login(*args, **kwargs):
        hold_id = guard.session_evidence_target("ft")
        result = original_login(*args, **kwargs)
        guard.clear_session_evidence("ft", hold_id=hold_id)
        return result

    def full_proof(provider):
        with defense.probe(provider) as nested:
            assert nested.allowed
            defense.clear(provider)
            sessions.checks.append(provider)
            return _check(failure=None)

    sessions.verify_recovery_article = verify_article
    sessions.login = verified_login
    sessions.provider_check = full_proof

    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=False
    )
    keeper._guard = guard
    keeper._utc_now = lambda: clock[0]

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert result.action is KeeperAction.RENEWED
    assert result.recovery.session_verified is True
    assert result.recovery.article_verified is True
    assert scopes == ["ft"]
    assert sessions.logins == [False]
    assert defense.status("ft") is None


@pytest.mark.parametrize(
    "blocker_kind",
    [
        "connection_blocker",
        "operator_action",
        "session_cooldown",
        "exhausted_escalation",
    ],
)
def test_keep_under_defense_checks_non_io_blockers_before_probe_gate(
    tmp_path, blocker_kind: str
):
    from contextlib import contextmanager

    from test_provider_guard import _check, _guard

    from newsclip.defense import BASE_COOLDOWN_SECONDS, DefenseState
    from newsclip.errors import ProviderDefenseError

    clock = [NOW]
    defense = DefenseState(tmp_path / "provider-defense", utc_now=lambda: clock[0])
    defense.arm("ft", origin="retrieval")
    clock[0] += timedelta(seconds=BASE_COOLDOWN_SECONDS + 1)
    before = defense.status("ft")
    assert before is not None and before.active_until < clock[0]

    guard, _ = _guard(tmp_path)
    guard.run("ft", lambda: _check(failure=ProviderCheckFailure.SESSION_REQUIRED))

    outcomes = KeeperOutcomeStore(tmp_path / "session-keeper", utc_now=lambda: clock[0])
    if blocker_kind == "connection_blocker":
        sessions = FakeSessions(status=SessionStatus.OPERATOR_ACTION)
        sessions.session_status = lambda provider_key: SessionHealth(
            provider=provider_key,
            account_key="default",
            status=SessionStatus.OPERATOR_ACTION,
            failure_reason_code="account_not_connected",
        )
    elif blocker_kind == "operator_action":
        sessions = FakeSessions(status=SessionStatus.OPERATOR_ACTION)
        sessions.session_status = lambda provider_key: SessionHealth(
            provider=provider_key,
            account_key="default",
            status=SessionStatus.OPERATOR_ACTION,
            failure_reason_code="account_alert",
        )
    elif blocker_kind == "session_cooldown":
        sessions = FakeSessions(
            status=SessionStatus.COOLDOWN,
            retry_not_before=clock[0] + timedelta(minutes=30),
        )
    else:
        sessions = FakeSessions(last_verified_at=clock[0] - timedelta(days=2))
        for _ in range(3):
            outcomes.record(
                KeeperResult(
                    provider="ft",
                    action=KeeperAction.RENEWAL_FAILED,
                    reason_code="paid_probe_inconclusive",
                ),
                max_age_hours=12,
            )
        assert outcomes.spend_escalation_canary("ft") is True

    sessions.defense_pending = lambda provider: defense.status(provider) is not None
    scopes: list[str] = []

    @contextmanager
    def recovery_scope(provider):
        with defense.probe(provider) as decision:
            if not decision.allowed:
                raise ProviderDefenseError(
                    "cooldown",
                    provider=provider,
                    retry_after_seconds=decision.retry_after_seconds,
                )
            scopes.append(provider)
            yield

    sessions.session_recovery_scope = recovery_scope
    keeper, _, _ = _keeper(
        tmp_path,
        sessions=sessions,
        guard=guard,
        outcomes=outcomes,
    )
    keeper._utc_now = lambda: clock[0]
    result = keeper.keep("ft", allow_credential_mint=True)

    assert scopes == []
    after = defense.status("ft")
    assert after is not None and after.active_until == before.active_until
    if blocker_kind == "session_cooldown":
        assert result.action is KeeperAction.COOLDOWN
    else:
        assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED


def test_active_automatic_recovery_does_not_suppress_renewal_failure_attention(
    tmp_path, monkeypatch
):
    from typer.testing import CliRunner

    from newsclip.cli import app
    from newsclip.errors import ContentNotFullError
    from newsclip.session_keeper import KeeperNextAction

    keeper, sessions, _, _, _ = _recovery_keeper(
        tmp_path,
        RecoverySessions(
            last_verified_at=NOW - timedelta(days=2),
            needs_credentials=True,
            article_failure=ContentNotFullError("paywall_teaser"),
        ),
    )
    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)

    result = keeper.keep("ft", allow_credential_mint=False)
    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    assert result.automatic_recovery_action == "wait_for_provider_check"
    assert result.needs_attention is True
    assert result.next_action is KeeperNextAction.ALLOW_CREDENTIAL_MINT
    assert result.repair_hint is not None
    assert "--allow-credential-mint" in result.repair_hint

    monkeypatch.setattr("newsclip.cli.build_auth_service", _CliService)
    monkeypatch.setattr(
        "newsclip.cli.build_session_keeper", lambda *args, **kwargs: keeper
    )
    invocation = CliRunner().invoke(app, ["auth", "keep", "ft", "--json"])
    assert invocation.exit_code == 1


def test_defense_canary_maps_check_in_progress_to_busy(tmp_path):
    from types import SimpleNamespace

    from newsclip.provider_guard import GuardAction

    class ContendedGuard(FakeGuard):
        def run_incident_review_canary(self, provider, check):
            return SimpleNamespace(action=GuardAction.CHECK_IN_PROGRESS)

    sessions = FakeSessions(last_verified_at=NOW - timedelta(days=2))
    sessions.defense_pending = lambda provider: True
    keeper, _, _ = _keeper(tmp_path, sessions=sessions, guard=ContendedGuard())

    result = keeper.keep("ft", allow_credential_mint=True)
    assert result.action is KeeperAction.BUSY
    assert result.reason_code == "check_in_progress"
    assert result.needs_attention is False


def test_post_renewal_defense_canary_failure_preserves_session_proof_and_revision(
    tmp_path,
):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from newsclip.provider_guard import GuardAction

    class FailingCanaryGuard(FakeGuard):
        def __init__(self) -> None:
            super().__init__(
                SimpleNamespace(action=GuardAction.SESSION_PROMOTION_REQUIRED)
            )

        def run_incident_review_canary(self, provider, check):
            return SimpleNamespace(action=GuardAction.TRANSIENT_FAILURE)

    sessions = FakeSessions(last_verified_at=NOW - timedelta(days=2))
    sessions.defense_pending = lambda provider: True
    sessions.session_recovery_scope = lambda provider: nullcontext()
    outcomes = KeeperOutcomeStore(tmp_path / "session-keeper", utc_now=lambda: NOW)
    keeper, _, _ = _keeper(
        tmp_path,
        sessions=sessions,
        guard=FailingCanaryGuard(),
        outcomes=outcomes,
    )

    result = keeper._keep("ft", allow_credential_mint=False)
    assert result.action is KeeperAction.COOLDOWN
    assert result.status is SessionStatus.VERIFIED
    assert result.session_proof_verified is True
    assert result.renewal_revision is not None


def test_interactive_signin_defers_pending_recovery_without_destroying_it(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus
    from newsclip.recovery_watch import RecoveryWatch
    from newsclip.session_keeper import KeeperOverallState

    controls = ConnectionControls(tmp_path / "sessions", clock=lambda: NOW.timestamp())
    controls.initialize("ft", "default")
    controls.begin("ft", "default")

    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    base_status = sessions.session_status

    def status_with_controls(provider_key: str) -> SessionHealth:
        blocker = controls.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
            )
        return base_status(provider_key)

    sessions.session_status = status_with_controls
    keeper, _, store, _, budget = _recovery_keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    assert result.needs_attention is False
    assert result.overall_state is KeeperOverallState.WAITING
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0

    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.reason == "connection_interactive"
    assert record.health.attempts == 0
    assert record.health.next_attempt_at is not None
    assert record.health.next_attempt_at > NOW
    assert record.health.next_attempt_at <= NOW + timedelta(minutes=15)

    dispatched: list[str] = []
    watch = RecoveryWatch(
        store,
        ("ft",),
        allow_credentials=False,
        runner=lambda provider, allow_creds, timeout: (
            dispatched.append(provider) or {"provider": provider, "action": "idle"}
        ),
        utc_now=lambda: NOW + timedelta(seconds=30),
    )
    try:
        watch.tick()
    finally:
        watch.close()
    assert dispatched == []


def test_interactive_signin_race_between_preflight_and_claim_defers_cleanly(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus
    from newsclip.session_keeper import KeeperOverallState

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "sessions", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")

    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    base_status = sessions.session_status

    def status_with_controls(provider_key: str) -> SessionHealth:
        blocker = controls.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
            )
        return base_status(provider_key)

    sessions.session_status = status_with_controls
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path,
        sessions=sessions,
        session_required=True,
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]

    original_claim = store.claim
    raced = [False]

    def racing_claim(provider: str, diagnostic_id: str | None):
        if not raced[0]:
            raced[0] = True
            controls.begin(provider, "default")
        return original_claim(provider, diagnostic_id)

    store.claim = racing_claim  # type: ignore[method-assign]

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    assert result.needs_attention is False
    assert result.overall_state is KeeperOverallState.WAITING
    assert sessions.logins == []

    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.reason == "connection_interactive"
    assert record.health.attempts == 0
    assert record.health.episode_attempts == 0
    assert record.reconciliation_started is False
    assert record.health.next_attempt_at is not None
    assert record.health.next_attempt_at > NOW

    # Once the interactive window expires and deferral elapses, the next eligible
    # cycle still performs full renewal (calls login) instead of read-only check.
    current_time[0] = NOW + timedelta(minutes=21)
    followup = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup.action is KeeperAction.RENEWED
    assert len(sessions.logins) == 1
    settled = store.load("ft")
    assert settled is not None
    assert settled.health.status is RecoveryStatus.SUCCEEDED


def test_interactive_window_closing_between_status_and_blocker_rechecks(
    tmp_path,
):
    from newsclip.models import RecoveryStatus

    sessions = RecoverySessions(needs_credentials=False)
    base_status = sessions.session_status
    calls = [0]

    def status_then_clear(provider_key: str) -> SessionHealth:
        calls[0] += 1
        if calls[0] == 1:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code="connection_interactive",
            )
        return base_status(provider_key)

    sessions.session_status = status_then_clear
    sessions.maintenance_blocker = lambda provider_key: None  # type: ignore[attr-defined]
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.RENEWED
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.SUCCEEDED
    assert record.health.reason != "account_action"


def test_interactive_signin_defers_when_defense_pending(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus
    from newsclip.recovery_watch import RecoveryWatch

    controls = ConnectionControls(tmp_path / "sessions", clock=lambda: NOW.timestamp())
    controls.initialize("ft", "default")
    controls.begin("ft", "default")

    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    sessions.defense_pending = lambda provider_key: True  # type: ignore[method-assign]
    keeper, _, store, _, _ = _recovery_keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    assert result.needs_attention is False
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.reason == "connection_interactive"
    assert record.health.next_attempt_at is not None
    assert record.health.next_attempt_at > NOW

    dispatched: list[str] = []
    watch = RecoveryWatch(
        store,
        ("ft",),
        allow_credentials=False,
        runner=lambda provider, allow_creds, timeout: (
            dispatched.append(provider) or {"provider": provider, "action": "idle"}
        ),
        utc_now=lambda: NOW + timedelta(seconds=30),
    )
    try:
        watch.tick()
    finally:
        watch.close()
    assert dispatched == []


def test_permanent_disconnect_still_stops_pending_recovery(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    controls = ConnectionControls(tmp_path / "sessions", clock=lambda: NOW.timestamp())
    controls.initialize("ft", "default")
    revision = controls.suspend("ft", "default")
    controls.disconnected("ft", "default", revision=revision)

    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.session_status = lambda provider_key: SessionHealth(
        provider=provider_key,
        account_key="default",
        status=SessionStatus.OPERATOR_ACTION,
        failure_reason_code=controls.maintenance_blocker(provider_key),
    )
    keeper, _, store, _, _ = _recovery_keeper(tmp_path, sessions=sessions)

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.FAILED
    assert record.health.reason == "account_action"
    assert record.health.next_attempt_at is None


def test_provider_guard_busy_during_recovery_defers_instead_of_terminally_failing(
    tmp_path,
):
    from types import SimpleNamespace

    from newsclip.models import RecoveryStatus
    from newsclip.provider_guard import GuardAction, ProviderGuardBusyError

    current_time = [NOW]
    sessions = RecoverySessions(needs_credentials=False)
    real_login = sessions.login
    busy = [True]

    def login_with_transient_busy_guard(*args, **kwargs):
        if busy[0]:
            raise ProviderGuardBusyError("provider guard lock busy")
        result = real_login(*args, **kwargs)
        guard.hold = None
        return result

    sessions.login = login_with_transient_busy_guard
    guard = FakeGuard(SimpleNamespace(action=GuardAction.SESSION_PROMOTION_REQUIRED))
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]
    keeper._guard = guard

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "provider_guard_busy"
    assert result.needs_attention is False
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.reason == "provider_guard_busy"
    assert record.reconciliation_started is False

    # Once contention clears, SESSION_PROMOTION_REQUIRED still allows renewal.
    busy[0] = False
    current_time[0] = NOW + timedelta(minutes=21)
    followup = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup.action is KeeperAction.RENEWED
    assert len(sessions.logins) == 1


def test_interrupted_running_recovery_does_not_replay_login_after_interactive_race(
    tmp_path,
):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "sessions", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")

    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]

    # Simulate an interrupted prior RUNNING dispatch (attempts=1, status=RUNNING).
    claimed = store.claim("ft", "prior-crash")
    assert claimed is not None and claimed.health.status is RecoveryStatus.RUNNING

    # Interactive sign-in starts right as reconciliation re-claims the interrupted run.
    original_claim = store.claim
    raced = [False]

    def racing_claim(provider: str, diagnostic_id: str | None):
        if not raced[0]:
            raced[0] = True
            controls.begin(provider, "default")
        return original_claim(provider, diagnostic_id)

    store.claim = racing_claim  # type: ignore[method-assign]
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    deferred = store.load("ft")
    assert deferred is not None
    assert deferred.health.attempts == 1
    assert deferred.reconciliation_started is True

    # After interactive window expires, reconciliation stays read-only (no replay).
    current_time[0] = NOW + timedelta(minutes=21)
    keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert sessions.logins == []


def test_late_interactive_race_and_post_verification_interactive_defer(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    # Case 1: Interactive window opens during recovery_generation() before login.
    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "sessions", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")
    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]

    base_gen = sessions.recovery_generation
    triggered = [False]

    def racing_generation(provider: str):
        if not triggered[0]:
            triggered[0] = True
            controls.begin(provider, "default")
        return base_gen(provider)

    sessions.recovery_generation = racing_generation  # type: ignore[method-assign]

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    rec = store.load("ft")
    assert rec is not None
    assert rec.health.attempts == 0
    assert rec.reconciliation_started is False

    current_time[0] = NOW + timedelta(minutes=21)
    followup = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup.action is KeeperAction.RENEWED
    assert len(sessions.logins) == 1

    # Case 2: Interactive window closes between _renewal_blocker and follow-up check.
    sessions2 = RecoverySessions(needs_credentials=False)
    base_status2 = sessions2.session_status
    post_verify_armed = [False]
    post_verify_seen = [False]

    def status_post_verify(provider_key: str) -> SessionHealth:
        if post_verify_armed[0] and not post_verify_seen[0]:
            post_verify_seen[0] = True
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code="connection_interactive",
            )
        return base_status2(provider_key)

    sessions2.session_status = status_post_verify
    sessions2.maintenance_blocker = lambda provider_key: None  # type: ignore[attr-defined]
    keeper2, _, store2, _, _ = _recovery_keeper(
        tmp_path / "case2", sessions=sessions2, session_required=True
    )
    real_session_verified = store2.session_verified

    def arm_post_verify(rec, **kwargs):
        result_rec = real_session_verified(rec, **kwargs)
        post_verify_armed[0] = True
        return result_rec

    store2.session_verified = arm_post_verify  # type: ignore[method-assign]
    res2 = keeper2.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert res2.action is KeeperAction.COOLDOWN
    assert res2.reason_code == "connection_interactive"
    rec2 = store2.load("ft")
    assert rec2 is not None
    assert rec2.health.status is RecoveryStatus.PENDING
    assert rec2.health.reason == "connection_interactive"


def test_failed_session_evidence_hold_clear_does_not_strand_running_recovery(tmp_path):
    from types import SimpleNamespace

    from newsclip.models import RecoveryStatus
    from newsclip.provider_guard import GuardAction, ProviderGuardPersistenceError

    sessions = RecoverySessions(needs_credentials=False)

    def login_with_broken_hold_clear(*args, **kwargs):
        raise ProviderGuardPersistenceError("provider guard hold clear failed")

    sessions.login = login_with_broken_hold_clear
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    keeper._guard = FakeGuard(
        SimpleNamespace(action=GuardAction.SESSION_PROMOTION_REQUIRED)
    )

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action in {KeeperAction.RENEWAL_FAILED, KeeperAction.CHECK_FAILED}
    assert result.needs_attention is True
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.FAILED
    assert record.health.status is not RecoveryStatus.RUNNING


def test_interactive_signin_during_publication_renewal_and_record_defers(
    tmp_path,
):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    # Subcase A: Interactive sign-in opens right before session publication.
    clock_a = [NOW]
    controls_a = ConnectionControls(
        tmp_path / "a-sessions", clock=lambda: clock_a[0].timestamp()
    )
    controls_a.initialize("ft", "default")
    sessions_a = RecoverySessions(needs_credentials=False)
    sessions_a.connection_controls = controls_a
    sessions_a.maintenance_blocker = controls_a.maintenance_blocker  # type: ignore[attr-defined]
    base_status_a = sessions_a.session_status

    def status_a(provider_key: str) -> SessionHealth:
        blocker = controls_a.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
            )
        return base_status_a(provider_key)

    def login_pub_race(provider_key: str, **kwargs):
        from newsclip.renewal_observation import renewal_observation_point

        sessions_a.logins.append(bool(kwargs.get("allow_credential_mint", True)))
        with renewal_observation_point(provider_key):
            controls_a.begin(provider_key, "default")
            with controls_a.publication(provider_key, "default", authority=True):
                pass

    sessions_a.session_status = status_a
    sessions_a.login = login_pub_race
    keeper_a, _, store_a, _, _ = _recovery_keeper(
        tmp_path / "a", sessions=sessions_a, session_required=True
    )
    store_a._now = lambda: clock_a[0]
    keeper_a._utc_now = lambda: clock_a[0]
    keeper_a._outcomes = KeeperOutcomeStore(
        tmp_path / "a-outcomes", utc_now=lambda: clock_a[0]
    )

    res_a = keeper_a.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert res_a.action is KeeperAction.COOLDOWN
    assert res_a.reason_code == "connection_interactive"
    rec_a = store_a.load("ft")
    assert rec_a is not None
    assert rec_a.health.status is RecoveryStatus.PENDING
    assert rec_a.health.reason == "connection_interactive"
    assert rec_a.reconciliation_started is True
    assert len(sessions_a.logins) == 1

    # Subcase B: Interactive sign-in starts right after login succeeds.
    clock_b = [NOW]
    controls_b = ConnectionControls(
        tmp_path / "b-sessions", clock=lambda: clock_b[0].timestamp()
    )
    controls_b.initialize("ft", "default")
    sessions_b = RecoverySessions(needs_credentials=False)
    sessions_b.connection_controls = controls_b
    sessions_b.maintenance_blocker = controls_b.maintenance_blocker  # type: ignore[attr-defined]
    base_status_b = sessions_b.session_status
    real_login_b = sessions_b.login

    def status_b(provider_key: str) -> SessionHealth:
        blocker = controls_b.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
            )
        return base_status_b(provider_key)

    def login_then_interactive(provider_key: str, **kwargs):
        out = real_login_b(provider_key, **kwargs)
        controls_b.begin(provider_key, "default")
        return out

    sessions_b.session_status = status_b
    sessions_b.login = login_then_interactive
    keeper_b, _, store_b, _, _ = _recovery_keeper(
        tmp_path / "b", sessions=sessions_b, session_required=True
    )
    store_b._now = lambda: clock_b[0]
    keeper_b._utc_now = lambda: clock_b[0]
    keeper_b._outcomes = KeeperOutcomeStore(
        tmp_path / "b-outcomes", utc_now=lambda: clock_b[0]
    )

    res_b = keeper_b.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert res_b.action is KeeperAction.COOLDOWN
    assert res_b.reason_code == "connection_interactive"
    rec_b = store_b.load("ft")
    assert rec_b is not None
    assert rec_b.health.status is RecoveryStatus.PENDING
    assert rec_b.reconciliation_started is True

    clock_b[0] = NOW + timedelta(minutes=21)
    followup_b = keeper_b.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup_b.action is KeeperAction.CHECKED
    assert len(sessions_b.logins) == 1

    # Subcase C: Interactive sign-in starts during outcome recording.
    clock_c = [NOW]
    controls_c = ConnectionControls(
        tmp_path / "c-sessions", clock=lambda: clock_c[0].timestamp()
    )
    controls_c.initialize("ft", "default")
    sessions_c = RecoverySessions(needs_credentials=False)
    sessions_c.connection_controls = controls_c
    sessions_c.maintenance_blocker = controls_c.maintenance_blocker  # type: ignore[attr-defined]
    base_status_c = sessions_c.session_status

    def status_c(provider_key: str) -> SessionHealth:
        blocker = controls_c.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
            )
        return base_status_c(provider_key)

    sessions_c.session_status = status_c
    keeper_c, _, store_c, _, _ = _recovery_keeper(
        tmp_path / "c", sessions=sessions_c, session_required=True
    )
    store_c._now = lambda: clock_c[0]
    keeper_c._utc_now = lambda: clock_c[0]
    outcomes_c = KeeperOutcomeStore(tmp_path / "c-outcomes", utc_now=lambda: clock_c[0])
    real_record_c = outcomes_c.record
    raced_c = [False]

    def record_with_interactive_race(*args, **kwargs):
        out = real_record_c(*args, **kwargs)
        if not raced_c[0]:
            raced_c[0] = True
            controls_c.begin("ft", "default")
        return out

    outcomes_c.record = record_with_interactive_race  # type: ignore[method-assign]
    keeper_c._outcomes = outcomes_c

    res_c = keeper_c.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert res_c.action is KeeperAction.COOLDOWN
    assert res_c.reason_code == "connection_interactive"
    rec_c = store_c.load("ft")
    assert rec_c is not None
    assert rec_c.health.status is RecoveryStatus.PENDING
    assert rec_c.health.session_verified is True
    assert rec_c.reconciliation_started is True

    clock_c[0] = NOW + timedelta(minutes=21)
    followup_c = keeper_c.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup_c.action is KeeperAction.CHECKED
    assert followup_c.recovery is not None
    assert followup_c.recovery.status is RecoveryStatus.SUCCEEDED
    assert followup_c.recovery.session_verified is True
    assert followup_c.recovery.article_verified is True
    assert len(sessions_c.logins) == 1


def test_real_provider_guard_contention_during_recovery_defers_and_retains_verification(
    tmp_path, monkeypatch
):
    from newsclip import composition
    from newsclip.models import RecoveryStatus
    from newsclip.provenance import BuildIdentity, BuildIdentitySource
    from newsclip.provider_guard import GuardAction, ProviderGuard, ProviderGuardStore

    current_time = [NOW]
    guard_store = ProviderGuardStore(
        tmp_path / "provider-guard",
        build_identity=BuildIdentity(
            revision="a" * 40,
            dirty=False,
            source_fingerprint="a" * 64,
            source=BuildIdentitySource.ENVIRONMENT,
        ),
        utc_now=lambda: current_time[0],
        lock_timeout_seconds=0.05,
    )
    guard = ProviderGuard(
        registry=composition.build_registry(),
        store=guard_store,
    )
    # Seed a real SESSION_PROMOTION_REQUIRED hold.
    guard.run(
        "ft",
        lambda: ProviderCheckResult(
            provider="ft",
            ok=False,
            failure=ProviderCheckFailure.SESSION_REQUIRED,
        ),
    )
    hold = guard.peek("ft")
    assert hold is not None and hold.action is GuardAction.SESSION_PROMOTION_REQUIRED

    # Wire the real best-effort composition callback on login.
    monkeypatch.setattr(composition, "build_provider_guard", lambda: guard)
    sessions = RecoverySessions(needs_credentials=False)
    real_login = sessions.login

    def login_with_real_hold_clear(provider_key: str, **kwargs):
        hold_id = guard.session_evidence_target(provider_key)
        out = real_login(provider_key, **kwargs)
        if hold_id is not None:
            composition._clear_session_evidence_hold(provider_key, hold_id)
        return out

    sessions.login = login_with_real_hold_clear
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]
    keeper._guard = guard

    # Hold the real guard lock while recovery runs (production callback swallows busy).
    with guard_store.locked("ft"):
        result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "provider_guard_busy"
    assert result.needs_attention is False
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.session_verified is True
    assert record.health.reason == "provider_guard_busy"
    assert record.reconciliation_started is True
    assert len(sessions.logins) == 1

    # Once the guard lock is released, follow-up clears the hold and reconciles
    # read-only without replaying login.
    current_time[0] = NOW + timedelta(minutes=21)
    followup = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup.action is KeeperAction.CHECKED
    assert followup.recovery is not None
    assert followup.recovery.status is RecoveryStatus.SUCCEEDED
    assert followup.recovery.session_verified is True
    assert followup.recovery.article_verified is True
    assert guard.peek("ft") is None
    assert len(sessions.logins) == 1


def test_dispatched_article_read_does_not_refund_attempt_on_interactive_race(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "sessions", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")
    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]

    def read_then_interactive(provider: str, url: str) -> None:
        sessions.article_checks.append(url)
        controls.begin(provider, "default")
        raise SessionRequiredError("session_required")

    sessions.verify_recovery_article = read_then_interactive  # type: ignore[method-assign]
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=False
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]

    result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    assert len(sessions.article_checks) == 1
    record = store.load("ft")
    assert record is not None
    assert record.health.status is RecoveryStatus.PENDING
    assert record.health.attempts == 1
    assert record.reconciliation_started is True
    assert record.session_required is True
    assert record.health.next_attempt_at is not None
    assert record.health.next_attempt_at >= NOW + timedelta(minutes=20)

    # Durable 20-minute backoff must block re-dispatch at +10 minutes.
    current_time[0] = NOW + timedelta(minutes=10)
    early = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert early.action is KeeperAction.COOLDOWN
    assert len(sessions.article_checks) == 1


def test_interactive_signin_after_publication_with_guard_contention_clears_hold(
    tmp_path, monkeypatch
):
    from newsclip import composition
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus
    from newsclip.provenance import BuildIdentity, BuildIdentitySource
    from newsclip.provider_guard import GuardAction, ProviderGuard, ProviderGuardStore
    from newsclip.renewal_observation import (
        current_revision,
        renewal_observation_point,
    )

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "sessions", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")
    guard_store = ProviderGuardStore(
        tmp_path / "provider-guard",
        build_identity=BuildIdentity(
            revision="a" * 40,
            dirty=False,
            source_fingerprint="a" * 64,
            source=BuildIdentitySource.ENVIRONMENT,
        ),
        utc_now=lambda: current_time[0],
        lock_timeout_seconds=0.05,
    )
    guard = ProviderGuard(
        registry=composition.build_registry(),
        store=guard_store,
    )
    guard.run(
        "ft",
        lambda: ProviderCheckResult(
            provider="ft",
            ok=False,
            failure=ProviderCheckFailure.SESSION_REQUIRED,
        ),
    )
    hold = guard.peek("ft")
    assert hold is not None and hold.action is GuardAction.SESSION_PROMOTION_REQUIRED

    outcomes = KeeperOutcomeStore(
        tmp_path / "outcomes", utc_now=lambda: current_time[0]
    )
    monkeypatch.setattr(composition, "build_provider_guard", lambda: guard)
    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    base_status = sessions.session_status
    real_login = sessions.login

    def status_with_controls(provider_key: str) -> SessionHealth:
        blocker = controls.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
                last_verified_at=sessions.last_verified_at,
            )
        return base_status(provider_key)

    def login_then_interactive_under_contention(provider_key: str, **kwargs):
        hold_id = guard.session_evidence_target(provider_key)
        with renewal_observation_point(provider_key):
            out = real_login(provider_key, **kwargs)
        # Interactive sign-in opens immediately after publication; service still
        # records verified_revision and attempts best-effort hold clear.
        controls.begin(provider_key, "default")
        outcomes.verified(provider_key, revision=current_revision(provider_key))
        if hold_id is not None:
            composition._clear_session_evidence_hold(provider_key, hold_id)
        return out

    sessions.session_status = status_with_controls
    sessions.login = login_then_interactive_under_contention
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]
    keeper._guard = guard
    keeper._outcomes = outcomes

    with guard_store.locked("ft"):
        result = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    rec = store.load("ft")
    assert rec is not None
    assert rec.health.status is RecoveryStatus.PENDING
    assert rec.health.session_verified is True
    assert rec.reconciliation_started is True
    assert rec.health.next_attempt_at is not None
    assert rec.health.next_attempt_at >= NOW + timedelta(minutes=20)
    assert len(sessions.logins) == 1

    # Durable 20-minute backoff must block re-dispatch at +1 minute.
    current_time[0] = NOW + timedelta(minutes=1)
    too_soon = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert too_soon.action is KeeperAction.COOLDOWN
    assert len(sessions.logins) == 1

    # Once backoff, interactive window, and guard contention clear, the
    # superseded hold is cleared and recovery reconciles read-only.
    current_time[0] = NOW + timedelta(minutes=25)
    followup = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert followup.action is KeeperAction.CHECKED
    assert followup.recovery is not None
    assert followup.recovery.status is RecoveryStatus.SUCCEEDED
    assert followup.recovery.session_verified is True
    assert followup.recovery.article_verified is True
    assert guard.peek("ft") is None
    assert len(sessions.logins) == 1


@pytest.mark.parametrize("case", ["fail", "pending", "replacement", "disconnect"])
def test_stale_verification_does_not_clear_protected_holds(tmp_path, monkeypatch, case):
    from test_provider_guard import _identity
    from test_renewal_ordering import failure

    from newsclip import composition
    from newsclip.connection_controls import ConnectionControls
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import RecoveryStatus
    from newsclip.provider_check import ProviderCheckFailure, ProviderCheckResult
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.renewal_observation import (
        current_revision,
        renewal_observation_point,
    )

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "sessions", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")
    outcomes = KeeperOutcomeStore(
        tmp_path / "outcomes", utc_now=lambda: current_time[0]
    )
    guard_store = ProviderGuardStore(
        tmp_path / "guard",
        build_identity=_identity(),
        utc_now=lambda: current_time[0],
        lock_timeout_seconds=0.01,
    )
    guard = ProviderGuard(
        registry=ProviderRegistry((FTProvider(),)),
        store=guard_store,
    )
    monkeypatch.setattr(composition, "build_provider_guard", lambda: guard)

    def create_hold() -> None:
        guard.run(
            "ft",
            lambda: ProviderCheckResult(
                provider="ft", ok=False, failure=ProviderCheckFailure.SESSION_REQUIRED
            ),
        )

    create_hold()
    current_time[0] = NOW + timedelta(minutes=1)

    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    base_status = sessions.session_status
    real_login = sessions.login

    def status_with_controls(provider_key: str) -> SessionHealth:
        blocker = controls.maintenance_blocker(provider_key)
        if blocker is not None:
            return SessionHealth(
                provider=provider_key,
                account_key="default",
                status=SessionStatus.OPERATOR_ACTION,
                failure_reason_code=blocker,
                last_verified_at=sessions.last_verified_at,
            )
        return base_status(provider_key)

    def login_then_interactive(provider_key: str, **kwargs):
        hold_id = guard.session_evidence_target(provider_key)
        with renewal_observation_point(provider_key):
            out = real_login(provider_key, **kwargs)
        controls.begin(provider_key, "default")
        outcomes.verified(provider_key, revision=current_revision(provider_key))
        if hold_id is not None:
            composition._clear_session_evidence_hold(provider_key, hold_id)
        return out

    sessions.session_status = status_with_controls
    sessions.login = login_then_interactive
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]
    keeper._guard = guard
    keeper._outcomes = outcomes

    with guard_store.locked("ft"):
        first = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert first.action is KeeperAction.COOLDOWN
    assert first.reason_code == "connection_interactive"
    assert guard.peek("ft") is not None

    if case == "fail":
        outcomes.record(failure(outcomes.issue_observation("ft")), max_age_hours=12)
    elif case == "pending":
        outcomes.issue_observation("ft")
    elif case == "replacement":
        original = guard.peek("ft")
        assert original is not None
        guard.acknowledge("ft", hold_id=original.hold_id)
        create_hold()
    elif case == "disconnect":
        disconnected = [False]

        def disconnect_after_status(provider_key: str) -> SessionHealth:
            health = status_with_controls(provider_key)
            if not disconnected[0]:
                disconnected[0] = True
                controls.disconnected(
                    provider_key, revision=controls.suspend(provider_key)
                )
            return health

        sessions.session_status = disconnect_after_status

    current_time[0] = NOW + timedelta(minutes=25)
    followup = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert guard.peek("ft") is not None
    if case == "disconnect":
        assert followup.action is KeeperAction.OPERATOR_ACTION_REQUIRED
        rec = store.load("ft")
        assert rec is not None
        assert rec.health.status is RecoveryStatus.FAILED
        assert rec.health.reason == "account_action"
    else:
        assert followup.action is KeeperAction.HELD


def test_pre_dispatch_interactive_rejection_preserves_recovery_and_credential_budgets(
    tmp_path,
):
    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_sessions import FakeAdapter, _store

    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness, RecoveryStatus
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    def _build(case_root: Path):
        t = [NOW]

        def now() -> datetime:
            return t[0]

        adapter = FakeAdapter(profile=case_root / "profiles/ft/default")
        sessions = _store(case_root / "state", clock=now, adapter=adapter)
        controls = sessions.connection_controls
        controls.initialize("ft")
        t[0] += timedelta(minutes=1)
        rec = RecoveryStore(case_root / "rec", utc_now=now)
        out = KeeperOutcomeStore(case_root / "out", utc_now=now)
        reg = ProviderRegistry((FTProvider(),))
        guard = ProviderGuard(
            registry=reg,
            store=ProviderGuardStore(
                case_root / "guard",
                build_identity=_identity(),
                utc_now=now,
                lock_timeout_seconds=0.01,
            ),
        )
        svc = NewsclipService(
            reg,
            Http(),
            TrafilaturaExtractor(),
            sessions=sessions,
            keeper_outcomes=out,
            recovery_store=rec,
            wall_clock=now,
        )
        budget = CredentialBudget(case_root / "budget", utc_now=now)
        keeper = SessionKeeper(
            sessions=svc,
            guard=guard,
            policy=KeeperPolicy(),
            utc_now=now,
            outcomes=out,
            recovery_store=rec,
            budget=budget,
            readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
        )
        rec.request(
            "ft",
            generation_id=svc.recovery_generation("ft"),
            url=ARTICLE_URL,
            incident_id=None,
            diagnostic_id="initial",
            session_required=True,
        )
        return t, adapter, controls, rec, budget, keeper

    # Case 1: Interactive sign-in opens right before require_maintenance().
    t1, adapter1, controls1, rec1, budget1, keeper1 = _build(tmp_path / "prelogin")
    orig_req = controls1.require_maintenance
    fired = [False]

    def race_req(*args, **kwargs):
        if not fired[0]:
            fired[0] = True
            controls1.begin("ft")
        return orig_req(*args, **kwargs)

    controls1.require_maintenance = race_req  # type: ignore[method-assign]
    first1 = keeper1.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert first1.action is KeeperAction.COOLDOWN
    assert first1.reason_code == "connection_interactive"
    state1 = rec1.load("ft")
    assert state1 is not None
    assert state1.health.attempts == 0
    assert state1.reconciliation_started is False
    assert adapter1.rehydrate_calls == 0
    assert adapter1.calls == 0
    assert budget1.attempts_today("ft") == 0

    t1[0] += timedelta(minutes=21)
    second1 = keeper1.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert second1.action is KeeperAction.RENEWED
    assert second1.recovery is not None
    assert second1.recovery.status is RecoveryStatus.SUCCEEDED

    # Case 2: Interactive sign-in opens during credential readiness probe.
    _, adapter2, controls2, _, budget2, keeper2 = _build(tmp_path / "creds")
    orig_probe = keeper2._readiness_probe
    probed = [False]

    def race_probe(provider: str):
        readiness = orig_probe(provider)
        if not probed[0]:
            probed[0] = True
            controls2.begin(provider)
        return readiness

    keeper2._readiness_probe = race_probe  # type: ignore[method-assign]
    first2 = keeper2.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert first2.action is KeeperAction.COOLDOWN
    assert first2.reason_code == "connection_interactive"
    assert adapter2.calls == 0
    assert budget2.attempts_today("ft") == 0


def test_propagated_guard_busy_after_publication_preserves_verified_proof_and_backoff(
    tmp_path,
):
    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_sessions import FakeAdapter, _cookie_payload, _store

    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness, RecoveryStatus
    from newsclip.provider_check import ProviderCheckFailure, ProviderCheckResult
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    t = [NOW]

    def now() -> datetime:
        return t[0]

    adapter = FakeAdapter(profile=tmp_path / "profiles/ft/default")
    sessions = _store(tmp_path / "state", clock=now, adapter=adapter)
    sessions.connection_controls.initialize("ft")
    sessions.import_cookies("ft", _cookie_payload())
    t[0] += timedelta(minutes=1)
    rec = RecoveryStore(tmp_path / "rec", utc_now=now)
    out = KeeperOutcomeStore(tmp_path / "out", utc_now=now)
    reg = ProviderRegistry((FTProvider(),))
    gs = ProviderGuardStore(
        tmp_path / "guard",
        build_identity=_identity(),
        utc_now=now,
        lock_timeout_seconds=0.01,
    )
    guard = ProviderGuard(registry=reg, store=gs)
    guard.run(
        "ft",
        lambda: ProviderCheckResult(
            provider="ft", ok=False, failure=ProviderCheckFailure.SESSION_REQUIRED
        ),
    )
    t[0] += timedelta(minutes=1)

    svc = NewsclipService(
        reg,
        Http(),
        TrafilaturaExtractor(),
        sessions=sessions,
        keeper_outcomes=out,
        recovery_store=rec,
        wall_clock=now,
        session_evidence_target=guard.session_evidence_target,
        on_session_verified=lambda p, h: guard.clear_session_evidence(p, hold_id=h),
    )
    login_calls: list[datetime] = []
    real_login = svc.login

    def counting_login(*args, **kwargs):
        login_calls.append(t[0])
        return real_login(*args, **kwargs)

    svc.login = counting_login  # type: ignore[method-assign]
    keeper = SessionKeeper(
        sessions=svc,
        guard=guard,
        policy=KeeperPolicy(),
        utc_now=now,
        outcomes=out,
        recovery_store=rec,
        budget=CredentialBudget(tmp_path / "budget", utc_now=now),
        readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
    )
    rec.request(
        "ft",
        generation_id=svc.recovery_generation("ft"),
        url=ARTICLE_URL,
        incident_id=None,
        diagnostic_id="initial",
        session_required=True,
    )

    with gs.locked("ft"):
        first = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert first.action is KeeperAction.COOLDOWN
    assert first.reason_code == "provider_guard_busy"
    state = rec.load("ft")
    assert state is not None
    assert state.health.attempts == 1
    assert state.reconciliation_started is True
    assert state.health.session_verified is True
    assert state.verified_renewal_revision == 1
    assert state.health.next_attempt_at == t[0] + timedelta(minutes=20)
    assert len(login_calls) == 1

    # At +1 minute, durable 20-minute backoff still prevents any replay.
    t[0] += timedelta(minutes=1)
    soon = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert soon.action is KeeperAction.COOLDOWN
    assert len(login_calls) == 1

    # At +21 minutes, superseded hold clears and reconciles without a second login.
    t[0] += timedelta(minutes=21)
    done = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert done.action is KeeperAction.CHECKED
    assert done.recovery is not None
    assert done.recovery.status is RecoveryStatus.SUCCEEDED
    assert guard.peek("ft") is None
    assert len(login_calls) == 1


def test_article_dispatch_checks_interactive_and_never_replays_failed_exact_read(
    tmp_path,
):
    from newsclip.connection_controls import ConnectionControls

    # Subcase A: Sign-in opens during guard.peek() right before article read.
    t1 = [NOW]
    controls1 = ConnectionControls(tmp_path / "s1", clock=lambda: t1[0].timestamp())
    controls1.initialize("ft", "default")
    sessions1 = RecoverySessions(needs_credentials=False)
    sessions1.connection_controls = controls1
    sessions1.maintenance_blocker = controls1.maintenance_blocker  # type: ignore[attr-defined]
    keeper1, _, store1, _, _ = _recovery_keeper(
        tmp_path / "k1", sessions=sessions1, session_required=False
    )
    store1._now = lambda: t1[0]
    keeper1._utc_now = lambda: t1[0]

    orig_peek = keeper1._guard.peek
    peeks = [0]

    def racing_peek(provider: str):
        res = orig_peek(provider)
        peeks[0] += 1
        if peeks[0] == 2:
            controls1.begin(provider, "default")
        return res

    keeper1._guard.peek = racing_peek  # type: ignore[method-assign]
    r1 = keeper1.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert r1.action is KeeperAction.COOLDOWN
    assert r1.reason_code == "connection_interactive"
    assert sessions1.article_checks == []
    rec1 = store1.load("ft")
    assert rec1 is not None
    assert rec1.health.attempts == 0

    t1[0] = NOW + timedelta(minutes=21)
    r1_done = keeper1.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert r1_done.action is KeeperAction.CHECKED
    assert len(sessions1.article_checks) == 1

    # Subcase B: Dispatched exact-URL read fails with session loss, then sign-in
    # defers recovery; without a new generation, the exact read is not replayed.
    t2 = [NOW]
    controls2 = ConnectionControls(tmp_path / "s2", clock=lambda: t2[0].timestamp())
    controls2.initialize("ft", "default")
    sessions2 = RecoverySessions(needs_credentials=False)
    sessions2.connection_controls = controls2
    sessions2.maintenance_blocker = controls2.maintenance_blocker  # type: ignore[attr-defined]

    def fail_then_interactive(provider: str, url: str) -> None:
        sessions2.article_checks.append(url)
        controls2.begin(provider, "default")
        raise SessionRequiredError("session_required")

    sessions2.verify_recovery_article = fail_then_interactive  # type: ignore[method-assign]
    keeper2, _, store2, _, _ = _recovery_keeper(
        tmp_path / "k2", sessions=sessions2, session_required=False
    )
    store2._now = lambda: t2[0]
    keeper2._utc_now = lambda: t2[0]

    r2 = keeper2.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert r2.action is KeeperAction.COOLDOWN
    assert r2.reason_code == "connection_interactive"
    assert len(sessions2.article_checks) == 1
    rec2 = store2.load("ft")
    assert rec2 is not None
    assert rec2.article_dispatched is True

    t2[0] = NOW + timedelta(minutes=21)
    r2_next = keeper2.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert r2_next.action is KeeperAction.CHECK_FAILED
    assert r2_next.reason_code == "session_required"
    assert len(sessions2.article_checks) == 1


def test_unstarted_failed_read_retry_defers_without_consuming_extra_attempt(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    t = [NOW]
    controls = ConnectionControls(tmp_path / "sessions", clock=lambda: t[0].timestamp())
    controls.initialize("ft", "default")
    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=False
    )
    store._now = lambda: t[0]
    keeper._utc_now = lambda: t[0]

    with store.operation("ft"):
        claimed = store.claim("ft", "first")
        assert claimed is not None
        store.finish(claimed, reason="read_timeout")

    t[0] = NOW + timedelta(minutes=21)
    orig_claim_retry = store.claim_read_retry
    raced = [False]

    def racing_claim_retry(provider: str, diagnostic_id: str | None):
        res = orig_claim_retry(provider, diagnostic_id)
        if not raced[0]:
            raced[0] = True
            controls.begin(provider, "default")
        return res

    store.claim_read_retry = racing_claim_retry  # type: ignore[method-assign]
    deferred = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert deferred.action is KeeperAction.COOLDOWN
    assert deferred.reason_code == "connection_interactive"
    state = store.load("ft")
    assert state is not None
    assert state.health.status is RecoveryStatus.FAILED
    assert state.health.reason == "read_timeout"
    assert state.health.attempts == 1
    assert state.health.episode_attempts == 1
    assert state.health.next_attempt_at is not None
    assert state.health.next_attempt_at > t[0]
    assert sessions.article_checks == []

    t[0] += timedelta(minutes=21)
    retried = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert retried.action is KeeperAction.CHECKED
    assert retried.recovery is not None
    assert retried.recovery.status is RecoveryStatus.SUCCEEDED
    assert retried.recovery.attempts == 2
    assert len(sessions.article_checks) == 1


def test_deferred_hold_clear_revalidates_proof_and_disconnect_under_guard_lock(
    tmp_path,
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import sleep

    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_renewal_ordering import failure
    from test_sessions import FakeAdapter, InconclusiveRecipe, _cookie_payload, _store

    from newsclip.errors import ProviderTransportError
    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness
    from newsclip.provider_check import ProviderCheckFailure, ProviderCheckResult
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    for scenario in ("superseded", "unresolved", "disconnected"):
        t = [NOW]

        def now(clock=t) -> datetime:
            return clock[0]

        root = tmp_path / scenario
        adapter = FakeAdapter(profile=root / "profiles/ft/default")
        sessions = _store(root / "state", clock=now, adapter=adapter)
        controls = sessions.connection_controls
        controls.initialize("ft")
        sessions.import_cookies("ft", _cookie_payload())
        t[0] += timedelta(minutes=1)
        rec = RecoveryStore(root / "rec", utc_now=now)
        out = KeeperOutcomeStore(root / "out", utc_now=now)
        reg = ProviderRegistry((FTProvider(),))
        gs = ProviderGuardStore(
            root / "guard",
            build_identity=_identity(),
            utc_now=now,
            lock_timeout_seconds=0.01,
        )
        guard = ProviderGuard(registry=reg, store=gs)
        guard.run(
            "ft",
            lambda: ProviderCheckResult(
                provider="ft", ok=False, failure=ProviderCheckFailure.SESSION_REQUIRED
            ),
        )
        t[0] += timedelta(minutes=1)
        http = Http()
        svc = NewsclipService(
            reg,
            http,
            TrafilaturaExtractor(),
            sessions=sessions,
            keeper_outcomes=out,
            recovery_store=rec,
            wall_clock=now,
            session_evidence_target=guard.session_evidence_target,
            on_session_verified=lambda p, h, g=guard: g.clear_session_evidence(
                p, hold_id=h
            ),
        )
        keeper = SessionKeeper(
            sessions=svc,
            guard=guard,
            policy=KeeperPolicy(),
            utc_now=now,
            outcomes=out,
            recovery_store=rec,
            budget=CredentialBudget(root / "budget", utc_now=now),
            readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
        )
        rec.request(
            "ft",
            generation_id=svc.recovery_generation("ft"),
            url=ARTICLE_URL,
            incident_id=None,
            diagnostic_id="initial",
            session_required=True,
        )

        # Initial cycle verifies session but hits guard lock contention.
        with gs.locked("ft"):
            first = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
        assert first.action is KeeperAction.COOLDOWN
        assert first.reason_code == "provider_guard_busy"
        assert guard.peek("ft") is not None

        t[0] += timedelta(minutes=21)
        gs._lock_timeout_seconds = 3.0
        entered = Event()
        orig_clear = guard.clear_session_evidence

        def wrapped_clear(*args, _orig=orig_clear, _ev=entered, **kwargs):
            _ev.set()
            return _orig(*args, **kwargs)

        guard.clear_session_evidence = wrapped_clear  # type: ignore[method-assign]
        with ThreadPoolExecutor(1) as pool:
            with gs.locked("ft"):
                future = pool.submit(
                    keeper.keep, "ft", allow_credential_mint=True, recovery_only=True
                )
                assert entered.wait(3)
                sleep(0.02)
                assert not future.done()
                if scenario == "superseded":
                    out.record(failure(out.issue_observation("ft")), max_age_hours=12)
                elif scenario == "unresolved":
                    sessions._recipes["ft"] = InconclusiveRecipe()
                    with pytest.raises(ProviderTransportError):
                        svc.login("ft", allow_credential_mint=False)
                else:
                    controls.disconnected("ft", revision=controls.suspend("ft"))
            result = future.result(timeout=4)

        assert guard.peek("ft") is not None
        assert http.calls == []
        if scenario == "disconnected":
            assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
            assert result.recovery is not None
            assert result.recovery.reason == "account_action"
        else:
            assert result.action is KeeperAction.HELD


def test_credential_budget_reserve_rechecks_interactive_under_budget_lock(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import sleep

    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_sessions import FakeAdapter, _store

    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    t = [NOW]
    adapter = FakeAdapter(profile=tmp_path / "profiles/ft/default")
    sessions = _store(tmp_path / "state", clock=lambda: t[0], adapter=adapter)
    controls = sessions.connection_controls
    controls.initialize("ft")
    t[0] += timedelta(minutes=1)
    rec = RecoveryStore(tmp_path / "rec", utc_now=lambda: t[0])
    out = KeeperOutcomeStore(tmp_path / "out", utc_now=lambda: t[0])
    reg = ProviderRegistry((FTProvider(),))
    guard = ProviderGuard(
        registry=reg,
        store=ProviderGuardStore(
            tmp_path / "guard", build_identity=_identity(), utc_now=lambda: t[0]
        ),
    )
    svc = NewsclipService(
        reg,
        Http(),
        TrafilaturaExtractor(),
        sessions=sessions,
        keeper_outcomes=out,
        recovery_store=rec,
        wall_clock=lambda: t[0],
    )
    budget = CredentialBudget(tmp_path / "budget", utc_now=lambda: t[0])
    keeper = SessionKeeper(
        sessions=svc,
        guard=guard,
        policy=KeeperPolicy(),
        utc_now=lambda: t[0],
        outcomes=out,
        recovery_store=rec,
        budget=budget,
        readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
    )
    rec.request(
        "ft",
        generation_id=svc.recovery_generation("ft"),
        url=ARTICLE_URL,
        incident_id=None,
        diagnostic_id="initial",
        session_required=True,
    )

    entered = Event()
    orig_reserve = budget.reserve

    def wrapped_reserve(*args, **kwargs):
        entered.set()
        return orig_reserve(*args, **kwargs)

    budget.reserve = wrapped_reserve  # type: ignore[method-assign]
    with ThreadPoolExecutor(1) as pool:
        with budget._locked("ft"):
            future = pool.submit(
                keeper.keep, "ft", allow_credential_mint=True, recovery_only=True
            )
            assert entered.wait(3)
            sleep(0.02)
            assert not future.done()
            controls.begin("ft")
        result = future.result(timeout=4)

    assert result.action is KeeperAction.COOLDOWN
    assert result.reason_code == "connection_interactive"
    assert budget.attempts_today("ft") == 0
    assert adapter.calls == 0


def test_article_dispatch_rechecks_interactive_under_recovery_lock(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import ExitStack
    from threading import Event
    from time import sleep

    from newsclip.connection_controls import ConnectionControls

    for session_required in (False, True):
        root = tmp_path / ("post" if session_required else "pre")
        t = [NOW]

        def clock_ts(clock=t) -> float:
            return clock[0].timestamp()

        def clock_now(clock=t) -> datetime:
            return clock[0]

        controls = ConnectionControls(root / "sessions", clock=clock_ts)
        controls.initialize("ft", "default")
        sessions = RecoverySessions(needs_credentials=False)
        sessions.connection_controls = controls
        sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
        keeper, _, store, _, _ = _recovery_keeper(
            root, sessions=sessions, session_required=session_required
        )
        store._now = clock_now
        keeper._utc_now = clock_now

        entered = Event()
        with ExitStack() as stack, ThreadPoolExecutor(1) as pool:
            hook_attr = "session_verified" if session_required else "claim"
            orig_hook = getattr(store, hook_attr)

            def acquire_lock_after(*args, _orig=orig_hook, _store=store, **kwargs):
                value = _orig(*args, **kwargs)
                stack.enter_context(_store._locked("ft"))
                return value

            setattr(store, hook_attr, acquire_lock_after)
            orig_mark = store.mark_article_dispatched

            def wrapped_mark(*args, _orig=orig_mark, _ev=entered, **kwargs):
                _ev.set()
                return _orig(*args, **kwargs)

            store.mark_article_dispatched = wrapped_mark  # type: ignore[method-assign]
            future = pool.submit(
                keeper.keep, "ft", allow_credential_mint=True, recovery_only=True
            )
            assert entered.wait(3)
            sleep(0.02)
            assert not future.done()
            controls.begin("ft", "default")
            stack.close()
            result = future.result(timeout=4)

        assert result.action is KeeperAction.COOLDOWN
        assert result.reason_code == "connection_interactive"
        assert sessions.article_checks == []
        state = store.load("ft")
        assert state is not None
        assert state.article_dispatched is False
        if session_required:
            assert state.health.session_verified is True
            assert state.health.attempts == 1
        else:
            assert state.health.attempts == 0


def test_historical_session_verified_does_not_count_as_fresh_dispatch_on_read_retry(
    tmp_path,
):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.errors import ProviderTransportError, TransportFailure
    from newsclip.models import RecoveryStatus

    t = [NOW]
    controls = ConnectionControls(tmp_path / "sessions", clock=lambda: t[0].timestamp())
    controls.initialize("ft", "default")
    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    fail_once = [True]
    orig_verify = sessions.verify_recovery_article

    def flaky_verify(provider: str, url: str) -> None:
        if fail_once[0]:
            fail_once[0] = False
            sessions.article_checks.append(url)
            raise ProviderTransportError(
                "fixture timeout", category=TransportFailure.TIMEOUT
            )
        orig_verify(provider, url)

    sessions.verify_recovery_article = flaky_verify  # type: ignore[method-assign]
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=True
    )
    store._now = lambda: t[0]
    keeper._utc_now = lambda: t[0]

    first = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert first.action is KeeperAction.CHECK_FAILED
    assert first.reason_code == "read_timeout"
    state1 = store.load("ft")
    assert state1 is not None
    assert state1.health.session_verified is True
    assert state1.health.attempts == 1

    # Interactive sign-in opens right before read retry dispatches.
    t[0] += timedelta(minutes=21)
    orig_peek = keeper._guard.peek
    peeks = [0]

    def racing_peek(provider: str):
        res = orig_peek(provider)
        peeks[0] += 1
        if peeks[0] == 2:
            controls.begin(provider, "default")
        return res

    keeper._guard.peek = racing_peek  # type: ignore[method-assign]
    deferred = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert deferred.action is KeeperAction.COOLDOWN
    assert deferred.reason_code == "connection_interactive"
    state2 = store.load("ft")
    assert state2 is not None
    assert state2.health.status is RecoveryStatus.FAILED
    assert state2.health.attempts == 1
    assert len(sessions.article_checks) == 1

    # Once interactive sign-in ends, retry succeeds on attempt 2 (not 3).
    t[0] += timedelta(minutes=21)
    keeper._guard.peek = orig_peek  # type: ignore[method-assign]
    done = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert done.action is KeeperAction.CHECKED
    assert done.recovery is not None
    assert done.recovery.status is RecoveryStatus.SUCCEEDED
    assert done.recovery.attempts == 2
    assert len(sessions.article_checks) == 2


def test_defer_before_dispatch_restores_expired_window_started_at(tmp_path):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    t = [NOW]
    controls = ConnectionControls(tmp_path / "sessions", clock=lambda: t[0].timestamp())
    controls.initialize("ft", "default")
    sessions = RecoverySessions(needs_credentials=False)
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path, sessions=sessions, session_required=False
    )
    store._now = lambda: t[0]
    keeper._utc_now = lambda: t[0]

    # Spend all 3 daily attempts in the first window, ending in a retryable failure.
    for idx in range(2):
        with store.operation("ft"):
            claimed = store.claim("ft", f"prior-{idx}")
            assert claimed is not None
            store.finish(claimed, reason=None, article_verified=True)
        t[0] += timedelta(minutes=21)
        store.request(
            "ft",
            generation_id=sessions.recovery_generation("ft"),
            url="https://www.ft.com/content/recovery-target",
            incident_id=None,
            diagnostic_id=f"next-{idx}",
            session_required=False,
        )
    with store.operation("ft"):
        claimed = store.claim("ft", "third")
        assert claimed is not None
        store.finish(claimed, reason="read_timeout")

    # After 25h the old window has expired; interactive sign-in interrupts the claim.
    t[0] += timedelta(hours=25)
    orig_claim_retry = store.claim_read_retry
    raced = [False]

    def racing_claim_retry(provider: str, diagnostic_id: str | None):
        res = orig_claim_retry(provider, diagnostic_id)
        if not raced[0]:
            raced[0] = True
            controls.begin(provider, "default")
        return res

    store.claim_read_retry = racing_claim_retry  # type: ignore[method-assign]
    deferred = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert deferred.action is KeeperAction.COOLDOWN
    assert deferred.reason_code == "connection_interactive"
    state = store.load("ft")
    assert state is not None
    assert state.health.attempts == 3
    assert state.health.budget_reset_at < t[0]

    # Once interactive sign-in closes, the expired window rolls and recovery succeeds.
    t[0] += timedelta(minutes=21)
    done = keeper.keep("ft", allow_credential_mint=False, recovery_only=True)
    assert done.action is KeeperAction.CHECKED
    assert done.recovery is not None
    assert done.recovery.status is RecoveryStatus.SUCCEEDED
    assert done.recovery.attempts == 1
    assert len(sessions.article_checks) == 1


def test_immediate_hold_clear_revalidates_proof_disconnect_and_interactive_under_lock(
    tmp_path, monkeypatch
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import sleep

    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_renewal_ordering import failure
    from test_sessions import FakeAdapter, _cookie_payload, _store

    from newsclip import composition
    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness, RecoveryStatus
    from newsclip.provider_check import ProviderCheckFailure, ProviderCheckResult
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    for path_kind in ("service", "keeper"):
        for scenario in ("superseded", "unresolved", "disconnected", "interactive"):
            t = [NOW]

            def now(clock=t) -> datetime:
                return clock[0]

            root = tmp_path / f"{path_kind}-{scenario}"
            adapter = FakeAdapter(profile=root / "profiles/ft/default")
            sessions = _store(root / "state", clock=now, adapter=adapter)
            controls = sessions.connection_controls
            controls.initialize("ft")
            sessions.import_cookies("ft", _cookie_payload())
            t[0] += timedelta(minutes=1)
            rec = RecoveryStore(root / "rec", utc_now=now)
            out = KeeperOutcomeStore(root / "out", utc_now=now)
            reg = ProviderRegistry((FTProvider(),))
            gs = ProviderGuardStore(
                root / "guard",
                build_identity=_identity(),
                utc_now=now,
                lock_timeout_seconds=3.0,
            )
            guard = ProviderGuard(registry=reg, store=gs)
            monkeypatch.setattr(composition, "build_provider_guard", lambda g=guard: g)
            guard.run(
                "ft",
                lambda: ProviderCheckResult(
                    provider="ft",
                    ok=False,
                    failure=ProviderCheckFailure.SESSION_REQUIRED,
                ),
            )
            t[0] += timedelta(minutes=1)
            http = Http()
            svc = NewsclipService(
                reg,
                http,
                TrafilaturaExtractor(),
                sessions=sessions,
                keeper_outcomes=out,
                recovery_store=rec,
                wall_clock=now,
                session_evidence_target=composition._session_evidence_target,
                on_session_verified=(
                    composition._clear_session_evidence_hold
                    if path_kind == "service"
                    else None
                ),
            )
            keeper = SessionKeeper(
                sessions=svc,
                guard=guard,
                policy=KeeperPolicy(),
                utc_now=now,
                outcomes=out,
                recovery_store=rec,
                budget=CredentialBudget(root / "budget", utc_now=now),
                readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
            )
            rec.request(
                "ft",
                generation_id=svc.recovery_generation("ft"),
                url=ARTICLE_URL,
                incident_id=None,
                diagnostic_id="initial",
                session_required=True,
            )

            entered = Event()
            orig_clear = guard.clear_session_evidence

            def wrapped_clear(*args, _orig=orig_clear, _ev=entered, **kwargs):
                _ev.set()
                return _orig(*args, **kwargs)

            guard.clear_session_evidence = wrapped_clear  # type: ignore[method-assign]
            with ThreadPoolExecutor(1) as pool:
                with gs.locked("ft"):
                    future = pool.submit(
                        keeper.keep,
                        "ft",
                        allow_credential_mint=True,
                        recovery_only=True,
                    )
                    assert entered.wait(3)
                    sleep(0.02)
                    assert not future.done()
                    if scenario == "superseded":
                        out.record(
                            failure(out.issue_observation("ft")), max_age_hours=12
                        )
                    elif scenario == "unresolved":
                        out.issue_observation("ft")
                    elif scenario == "disconnected":
                        controls.disconnected("ft", revision=controls.suspend("ft"))
                    else:
                        controls.begin("ft")
                result = future.result(timeout=4)

            assert guard.peek("ft") is not None
            assert http.calls == []
            if scenario == "interactive":
                assert result.action is KeeperAction.COOLDOWN
                assert result.reason_code == "connection_interactive"
                saved = rec.load("ft")
                assert saved is not None
                assert saved.health.status is RecoveryStatus.PENDING
                assert saved.health.session_verified is True
                assert saved.verified_renewal_revision == 1
                assert saved.verified_hold_id is not None
            elif scenario == "disconnected":
                assert result.action is KeeperAction.OPERATOR_ACTION_REQUIRED
                assert result.reason_code == "connection_disconnected"


def test_closing_interactive_window_after_article_dispatch_denial_still_defers(
    tmp_path,
):
    from newsclip.connection_controls import ConnectionControls
    from newsclip.models import RecoveryStatus

    for session_required in (False, True):
        root = tmp_path / ("post" if session_required else "pre")
        t = [NOW]

        def clock_ts(clock=t) -> float:
            return clock[0].timestamp()

        def clock_now(clock=t) -> datetime:
            return clock[0]

        controls = ConnectionControls(root / "sessions", clock=clock_ts)
        controls.initialize("ft", "default")
        sessions = RecoverySessions(needs_credentials=False)
        sessions.connection_controls = controls
        sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
        keeper, _, store, _, _ = _recovery_keeper(
            root, sessions=sessions, session_required=session_required
        )
        store._now = clock_now
        keeper._utc_now = clock_now

        orig_mark = store.mark_article_dispatched
        raced = [False]

        def open_then_cancel(*args, _orig=orig_mark, _raced=raced, _c=controls, **kw):
            if not _raced[0]:
                _raced[0] = True
                allow = kw["allow"]

                def racing_allow() -> bool:
                    rev = _c.begin("ft", "default")
                    verdict = allow()
                    assert verdict is False
                    _c.cancel("ft", "default", rev)
                    return verdict

                return _orig(*args, allow=racing_allow)
            return _orig(*args, **kw)

        store.mark_article_dispatched = open_then_cancel  # type: ignore[method-assign]
        deferred = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
        assert deferred.action is KeeperAction.COOLDOWN
        assert deferred.reason_code == "connection_interactive"
        assert sessions.article_checks == []
        state = store.load("ft")
        assert state is not None
        assert state.health.status is RecoveryStatus.PENDING
        assert state.article_dispatched is False
        assert state.health.attempts == (1 if session_required else 0)

        t[0] += timedelta(minutes=21)
        done = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
        assert done.action is KeeperAction.CHECKED
        assert done.recovery is not None
        assert done.recovery.status is RecoveryStatus.SUCCEEDED
        assert len(sessions.article_checks) == 1


def test_immediate_hold_clear_retains_interactive_denial_when_window_closes(
    tmp_path, monkeypatch
):
    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_sessions import FakeAdapter, _cookie_payload, _store

    from newsclip import composition
    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness, RecoveryStatus
    from newsclip.provider_check import ProviderCheckFailure, ProviderCheckResult
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    t = [NOW]

    def now() -> datetime:
        return t[0]

    adapter = FakeAdapter(profile=tmp_path / "profiles/ft/default")
    sessions = _store(tmp_path / "state", clock=now, adapter=adapter)
    controls = sessions.connection_controls
    controls.initialize("ft")
    sessions.import_cookies("ft", _cookie_payload())
    t[0] += timedelta(minutes=1)
    rec = RecoveryStore(tmp_path / "rec", utc_now=now)
    out = KeeperOutcomeStore(tmp_path / "out", utc_now=now)
    reg = ProviderRegistry((FTProvider(),))
    gs = ProviderGuardStore(
        tmp_path / "guard",
        build_identity=_identity(),
        utc_now=now,
        lock_timeout_seconds=3.0,
    )
    guard = ProviderGuard(registry=reg, store=gs)
    monkeypatch.setattr(composition, "build_provider_guard", lambda: guard)
    guard.run(
        "ft",
        lambda: ProviderCheckResult(
            provider="ft",
            ok=False,
            failure=ProviderCheckFailure.SESSION_REQUIRED,
        ),
    )
    t[0] += timedelta(minutes=1)
    http = Http()
    svc = NewsclipService(
        reg,
        http,
        TrafilaturaExtractor(),
        sessions=sessions,
        keeper_outcomes=out,
        recovery_store=rec,
        wall_clock=now,
        session_evidence_target=composition._session_evidence_target,
        on_session_verified=None,
    )
    keeper = SessionKeeper(
        sessions=svc,
        guard=guard,
        policy=KeeperPolicy(),
        utc_now=now,
        outcomes=out,
        recovery_store=rec,
        budget=CredentialBudget(tmp_path / "budget", utc_now=now),
        readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
    )
    rec.request(
        "ft",
        generation_id=svc.recovery_generation("ft"),
        url=ARTICLE_URL,
        incident_id=None,
        diagnostic_id="initial",
        session_required=True,
    )

    orig_clear = guard.clear_session_evidence
    raced = [False]

    def open_then_cancel_during_clear(provider, *, hold_id, should_clear=None):
        if not raced[0] and should_clear is not None:
            raced[0] = True

            def racing_should_clear(current_hold):
                rev = controls.begin(provider)
                verdict = should_clear(current_hold)
                assert verdict is False
                controls.cancel(provider, "default", rev)
                return verdict

            return orig_clear(
                provider, hold_id=hold_id, should_clear=racing_should_clear
            )
        return orig_clear(provider, hold_id=hold_id, should_clear=should_clear)

    guard.clear_session_evidence = open_then_cancel_during_clear  # type: ignore[method-assign]
    deferred = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert deferred.action is KeeperAction.COOLDOWN
    assert deferred.reason_code == "connection_interactive"
    assert guard.peek("ft") is not None
    assert http.calls == []
    saved = rec.load("ft")
    assert saved is not None
    assert saved.health.status is RecoveryStatus.PENDING
    assert saved.health.session_verified is True
    assert saved.verified_renewal_revision == 1
    assert saved.verified_hold_id is not None

    # After backoff, deferred clearance clears the hold and reconciles read-only.
    t[0] += timedelta(minutes=21)
    done = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert done.action is KeeperAction.CHECKED
    assert done.recovery is not None
    assert done.recovery.status is RecoveryStatus.SUCCEEDED
    assert guard.peek("ft") is None
    assert len(http.calls) == 1


@pytest.mark.parametrize("timing", ["precheck", "under_lock"])
def test_immediate_hold_clear_retains_interactive_when_cancelled_after_status_read(
    tmp_path, monkeypatch, timing
):
    from test_ft_account_action import ARTICLE_URL, Http
    from test_provider_guard import _identity
    from test_sessions import FakeAdapter, _cookie_payload, _store

    from newsclip import composition
    from newsclip.extraction import TrafilaturaExtractor
    from newsclip.keeper_outcomes import KeeperOutcomeStore
    from newsclip.models import ProviderReadiness, RecoveryStatus
    from newsclip.provider_check import ProviderCheckFailure, ProviderCheckResult
    from newsclip.provider_guard import ProviderGuard, ProviderGuardStore
    from newsclip.providers import ProviderRegistry
    from newsclip.providers.ft import FTProvider
    from newsclip.recovery import RecoveryStore
    from newsclip.service import NewsclipService

    t = [NOW]

    def now() -> datetime:
        return t[0]

    adapter = FakeAdapter(profile=tmp_path / "profiles/ft/default")
    sessions = _store(tmp_path / "state", clock=now, adapter=adapter)
    controls = sessions.connection_controls
    controls.initialize("ft")
    sessions.import_cookies("ft", _cookie_payload())
    t[0] += timedelta(minutes=1)
    rec = RecoveryStore(tmp_path / "rec", utc_now=now)
    out = KeeperOutcomeStore(tmp_path / "out", utc_now=now)
    reg = ProviderRegistry((FTProvider(),))
    gs = ProviderGuardStore(
        tmp_path / "guard",
        build_identity=_identity(),
        utc_now=now,
        lock_timeout_seconds=3.0,
    )
    guard = ProviderGuard(registry=reg, store=gs)
    monkeypatch.setattr(composition, "build_provider_guard", lambda: guard)
    guard.run(
        "ft",
        lambda: ProviderCheckResult(
            provider="ft",
            ok=False,
            failure=ProviderCheckFailure.SESSION_REQUIRED,
        ),
    )
    t[0] += timedelta(minutes=1)
    http = Http()
    svc = NewsclipService(
        reg,
        http,
        TrafilaturaExtractor(),
        sessions=sessions,
        keeper_outcomes=out,
        recovery_store=rec,
        wall_clock=now,
        session_evidence_target=composition._session_evidence_target,
        on_session_verified=None,
    )
    keeper = SessionKeeper(
        sessions=svc,
        guard=guard,
        policy=KeeperPolicy(),
        utc_now=now,
        outcomes=out,
        recovery_store=rec,
        budget=CredentialBudget(tmp_path / "budget", utc_now=now),
        readiness_probe=lambda p: ProviderReadiness(provider=p, missing=()),
    )
    rec.request(
        "ft",
        generation_id=svc.recovery_generation("ft"),
        url=ARTICLE_URL,
        incident_id=None,
        diagnostic_id="initial",
        session_required=True,
    )

    orig_status = svc.session_status
    orig_session_verified = rec.session_verified
    orig_clear = guard.clear_session_evidence
    armed = [False]
    fired = [False]

    def racing_status(provider: str) -> SessionHealth:
        if armed[0] and not fired[0]:
            fired[0] = True
            rev = controls.begin(provider)
            health = orig_status(provider)
            assert health.status is SessionStatus.OPERATOR_ACTION
            assert health.failure_reason_code == "connection_interactive"
            controls.cancel(provider, "default", rev)
            assert controls.maintenance_blocker(provider) is None
            return health
        return orig_status(provider)

    svc.session_status = racing_status  # type: ignore[method-assign]

    if timing == "precheck":

        def arm_after_persist(*args, **kwargs):
            res = orig_session_verified(*args, **kwargs)
            armed[0] = True
            return res

        rec.session_verified = arm_after_persist  # type: ignore[method-assign]
    else:

        def arm_inside_clear(provider, *, hold_id, should_clear=None):
            if should_clear is not None and not fired[0]:

                def wrapped_should_clear(current_hold):
                    armed[0] = True
                    return should_clear(current_hold)

                return orig_clear(
                    provider, hold_id=hold_id, should_clear=wrapped_should_clear
                )
            return orig_clear(provider, hold_id=hold_id, should_clear=should_clear)

        guard.clear_session_evidence = arm_inside_clear  # type: ignore[method-assign]

    deferred = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert fired[0] is True
    assert deferred.action is KeeperAction.COOLDOWN
    assert deferred.reason_code == "connection_interactive"
    assert guard.peek("ft") is not None
    assert http.calls == []
    saved = rec.load("ft")
    assert saved is not None
    assert saved.health.status is RecoveryStatus.PENDING
    assert saved.health.session_verified is True
    assert saved.verified_renewal_revision == 1
    assert saved.verified_hold_id is not None

    t[0] += timedelta(minutes=21)
    done = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert done.action is KeeperAction.CHECKED
    assert done.recovery is not None
    assert done.recovery.status is RecoveryStatus.SUCCEEDED
    assert guard.peek("ft") is None
    assert len(http.calls) == 1


@pytest.mark.parametrize(
    ("case", "expected_reads"),
    [
        ("before_claim", 2),
        ("new_gen_after_dispatch", 2),
        ("verified_after_dispatch", 3),
        ("read_crash_replaced_gen", 1),
    ],
)
def test_reconciliation_dispatch_tracks_generation_and_pre_claim_deferral(
    tmp_path, case, expected_reads
):
    from uuid import uuid4

    from newsclip.connection_controls import ConnectionControls

    class _Crash(BaseException):
        pass

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "ctrl", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")
    sessions = RecoverySessions(
        needs_credentials=True,
        article_failure=SessionRequiredError("session_missing"),
    )
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]

    keeper, _, store, _, _ = _recovery_keeper(
        tmp_path / "state", sessions=sessions, session_required=False
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]

    orig_login = sessions.login
    orig_verify = sessions.verify_recovery_article

    if case == "read_crash_replaced_gen":
        sessions.generation = uuid4()
        sessions.article_failure = _Crash()
        with pytest.raises(_Crash):
            keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
        sessions.article_failure = None
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
        assert sessions.logins == []
        assert len(sessions.article_checks) == expected_reads
        return

    def crashing_login(*args, **kwargs):
        if case == "verified_after_dispatch":
            result = orig_login(*args, **kwargs)
            sessions.article_failure = _Crash()
            return result
        if case == "new_gen_after_dispatch":
            sessions.generation = uuid4()
        raise _Crash()

    sessions.login = crashing_login  # type: ignore[method-assign]
    with pytest.raises(_Crash):
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True)

    sessions.login = orig_login  # type: ignore[method-assign]
    sessions.article_failure = None
    prior_logins = len(sessions.logins)

    if case == "before_claim":
        controls.begin("ft", "default")
    else:

        def defer_after_dispatch(provider: str, url: str) -> None:
            sessions.article_checks.append(url)
            controls.begin(provider, "default")
            raise SessionRequiredError("connection_interactive")

        sessions.verify_recovery_article = defer_after_dispatch  # type: ignore[method-assign]

    deferred = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert deferred.action is KeeperAction.COOLDOWN
    assert deferred.reason_code == "connection_interactive"

    sessions.verify_recovery_article = orig_verify  # type: ignore[method-assign]
    current_time[0] += timedelta(minutes=21)
    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)

    assert len(sessions.logins) == prior_logins
    assert len(sessions.article_checks) == expected_reads


@pytest.mark.parametrize(
    "path", ["direct", "preclaim", "during_claim", "changed_again"]
)
def test_replaced_generation_read_crash_never_replays_when_session_required(
    tmp_path, path
):
    from uuid import uuid4

    from newsclip.connection_controls import ConnectionControls

    class _Crash(BaseException):
        pass

    current_time = [NOW]
    controls = ConnectionControls(
        tmp_path / "ctrl", clock=lambda: current_time[0].timestamp()
    )
    controls.initialize("ft", "default")
    sessions = RecoverySessions()
    sessions.connection_controls = controls
    sessions.maintenance_blocker = controls.maintenance_blocker  # type: ignore[attr-defined]
    keeper, _, store, original, budget = _recovery_keeper(
        tmp_path / "state", sessions=sessions, session_required=True
    )
    store._now = lambda: current_time[0]
    keeper._utc_now = lambda: current_time[0]

    replacement = uuid4()
    assert replacement != original.generation_id
    sessions.generation = replacement
    sessions.article_failure = _Crash()
    with pytest.raises(_Crash):
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True)

    sessions.article_failure = None
    if path == "preclaim":
        controls.begin("ft", "default")
    elif path == "during_claim":
        orig_claim = store.claim

        def racing_claim(*args):
            controls.begin("ft", "default")
            return orig_claim(*args)

        store.claim = racing_claim  # type: ignore[method-assign]

    if path in {"preclaim", "during_claim"}:
        deferred = keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
        assert deferred.action is KeeperAction.COOLDOWN
        assert deferred.reason_code == "connection_interactive"
        if path == "during_claim":
            store.claim = orig_claim  # type: ignore[method-assign]
        current_time[0] += timedelta(minutes=21)

    if path == "changed_again":
        sessions.generation = uuid4()

    keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert sessions.logins == []
    assert budget.attempts_today("ft") == 0
    assert len(sessions.article_checks) == (2 if path == "changed_again" else 1)


@pytest.mark.parametrize("terminal", ["worker_failed", "interrupted_reconciliation"])
def test_fresh_guarded_proof_reconciles_after_crash_settlement(tmp_path, terminal):
    from test_recovery_workflow import _workflow

    from newsclip.provider_check import ProviderCheckObservation

    class _Crash(BaseException):
        pass

    keeper, sessions, store, original, _, clock = _workflow(tmp_path)
    if terminal == "interrupted_reconciliation":
        store.claim("ft", "initial")
    sessions.article_failure = _Crash()
    with pytest.raises(_Crash):
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True)
    assert len(sessions.article_checks) == 1

    if terminal == "worker_failed":
        store.worker_failed("ft", original.health.request_id)
    else:
        keeper.keep("ft", allow_credential_mint=True, recovery_only=True)

    failed = store.load("ft")
    assert failed is not None
    assert failed.health.status.value == "failed"

    clock.now += timedelta(minutes=21)
    keeper._guard = FakeGuard(
        observation=ProviderCheckObservation(
            provider="ft",
            checked_at=clock.now,
            check=_check(ok=True, provider="ft"),
        )
    )
    sessions.article_failure = None
    keeper.keep("ft", allow_credential_mint=True, reconcile_failed_recovery=True)
    healed = store.load("ft")
    assert healed is not None
    assert healed.last_reconciliation_check_at == clock.now
    assert healed.health.article_verified is True
    assert sessions.logins == []
    assert len(sessions.article_checks) == 2
