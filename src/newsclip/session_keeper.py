"""Scheduled session upkeep with an explicit credential budget.

The keeper is the only actor allowed to renew a session without a human
present. It exists because the serving process deliberately cannot log in:
holding that capability in a long-running, publicly routed process would put
subscription credentials behind the same attack surface as article retrieval.

Its decisions are bounded rather than adaptive. It spends at most a fixed
number of credential attempts per day and treats every terminal login verdict
as an operator escalation instead of a reason to try again. Nothing here
clears a hold, and nothing retries a provider that has just refused.

It refuses to touch a held provider with one deliberate exception: a hold
whose named remedy *is* session renewal or promotion. Allow bounded renewal
under those holds so the event required to clear them can occur. Warm-first
reuse, readiness gating and the same daily credential budget still apply;
success clears the hold through the guard's evidence path.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import Field
from signin_window.sessions import AttemptBudget

from .acquisition import (
    ChallengeMode,
    LoginResult,
)
from .errors import (
    NOT_ENTITLED_REASON,
    RETRYABLE_READ_FAILURES,
    ContentNotFullError,
    OperatorActionRequiredError,
    PersistenceError,
    ProviderDefenseError,
    ProviderTransportError,
    SessionRequiredError,
    retryable_read_reason,
)
from .keeper_outcomes import PAID_PROBE_INCONCLUSIVE, KeeperOutcome, RenewalDecision
from .models import (
    FrozenModel,
    ProviderReadiness,
    RecoveryHealth,
    RecoveryStatus,
    SessionHealth,
    SessionStatus,
)
from .provider_check import (
    ProviderCheckFailure,
    ProviderCheckObservation,
    ProviderCheckResult,
)
from .provider_guard import (
    SESSION_EVIDENCE_ACTIONS,
    CurrentHoldHealth,
    GuardAction,
    GuardResult,
    ProviderGuardBusyError,
    ProviderGuardPersistenceError,
    ProviderHold,
)
from .provider_keys import PROVIDER_KEY_PATTERN, is_provider_key
from .recovery import RecoveryBusyError, RecoveryRecord, RecoveryStore
from .results import classify_error
from .session_lifetimes import SessionLifetimeStore

_MAX_BUDGET_BYTES = 64 * 1024
_CREDENTIAL_MINT_NOT_PERMITTED = "credential_mint_not_permitted"
_CREDENTIAL_HOST_NOT_READY = "credential_host_not_ready"
_CREDENTIAL_BUDGET_SPENT = "credential_budget_spent"
_UNCLASSIFIED = "unclassified_error"
_DIAGNOSTIC_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,127}$"
_LOCK_TIMEOUT_SECONDS = 5.0
#: The budget is expressed per day; nothing has needed a second period.
_WINDOW = timedelta(hours=24)

#: Repeated inconclusive probes justify diagnostic review and reduced probe
#: frequency. Repetition of one article is not evidence of an account problem.
_PAID_PROBE_INCONCLUSIVE = PAID_PROBE_INCONCLUSIVE
_INCONCLUSIVE_STREAK = 3
#: The escalation's own reason: the action that actually resolves this.
_VERIFICATION_UNRESOLVED = "session_verification_unresolved"
#: The deployed keeper's cadence: the soonest a scheduled cycle can clear a
#: hold that blocks recovery, and so the watcher's floor for re-looking.
_HELD_RECOVERY_RECHECK = timedelta(hours=1)
#: Bounded deferral window while a human interactive sign-in is in progress.
_INTERACTIVE_RECOVERY_MIN_DEFER = timedelta(seconds=60)
_INTERACTIVE_RECOVERY_DEFAULT_DEFER = timedelta(minutes=10)
_INTERACTIVE_RECOVERY_MAX_DEFER = timedelta(minutes=15)


#: A reason code is a short internal token such as ``account_alert``. Anything
#: else is dropped rather than written to a scheduler log, so no provider text
#: or secret material can ride out on this field.
_REASON_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _reason_code_value(candidate: str | None) -> str | None:
    if candidate is None:
        return None
    return candidate if _REASON_CODE.fullmatch(candidate) else None


def _reason_code(error: BaseException) -> str | None:
    return _reason_code_value(str(error))


def _failure_reason(error: BaseException) -> str:
    """Name every failure, so silence and "I do not know" cannot look alike.

    The shared classifier is the repository's single answer to "what class of
    failure is this", and exists so adapters do not each re-derive it. A
    specific bounded code from the error itself is kept when there is one;
    otherwise the shared category names it, and anything unrecognized is
    labelled rather than left empty.
    """

    # An article outside the subscription is a settled verdict, not a content
    # failure the automatic retry could change.
    if isinstance(error, ContentNotFullError) and str(error) == NOT_ENTITLED_REASON:
        return NOT_ENTITLED_REASON
    if isinstance(error, (ProviderTransportError, SessionRequiredError)):
        code = _reason_code(error)
        if code is not None and code not in {
            *RETRYABLE_READ_FAILURES,
            _CREDENTIAL_BUDGET_SPENT,
            "content_not_full",
        }:
            return code
    classified = classify_error(error)
    if classified is not None:
        category, _ = classified
        return category.value
    return _UNCLASSIFIED


class KeeperAction(StrEnum):
    """What the keeper did, or why it deliberately did nothing."""

    IDLE = "idle"
    BUSY = "busy"
    FRESH = "fresh"
    RENEWED = "renewed"
    HELD = "held"
    COOLDOWN = "cooldown"
    OPERATOR_ACTION_REQUIRED = "operator_action_required"
    RENEWAL_FAILED = "renewal_failed"
    #: A sessionless provider served its canary article. Nothing was renewed
    #: because there is no session to renew; the cycle watched it instead.
    CHECKED = "checked"
    #: A sessionless provider stopped serving. Nothing here can renew its way
    #: out of that — its transport is what drifted.
    CHECK_FAILED = "check_failed"


class KeeperOverallState(StrEnum):
    """One unambiguous headline for humans and alert automation."""

    HEALTHY = "healthy"
    WAITING = "waiting"
    NEEDS_ATTENTION = "needs_attention"


class KeeperNextAction(StrEnum):
    """Stable operator action paired with the human-readable repair hint."""

    PROVIDER_CHECK_THEN_HEAL = "provider_check_then_heal"
    ALLOW_CREDENTIAL_MINT = "allow_credential_mint"
    REPAIR_KEEPER_READINESS = "repair_keeper_readiness"
    ACKNOWLEDGE_HOLD = "acknowledge_hold"
    REVIEW_ACCOUNT = "review_account"
    REVIEW_PROVIDER = "review_provider"
    HEAL = "heal"
    WAIT_FOR_RECOVERY = "wait_for_recovery"
    REVIEW_RECOVERY = "review_recovery"
    UPDATE_HTTP_FINGERPRINT = "update_http_fingerprint"


#: Actions that leave the provider usable right now.
_USABLE_ACTIONS = frozenset(
    {KeeperAction.FRESH, KeeperAction.RENEWED, KeeperAction.CHECKED}
)

#: Actions a person has to resolve. A cooldown is deliberately absent: it is
#: the system waiting exactly as designed, and paging someone for it trains
#: them to ignore the alerts that do matter.
_ATTENTION_ACTIONS = frozenset(
    {
        KeeperAction.HELD,
        KeeperAction.OPERATOR_ACTION_REQUIRED,
        KeeperAction.RENEWAL_FAILED,
        KeeperAction.CHECK_FAILED,
    }
)


class KeeperResult(FrozenModel):
    provider: str = Field(pattern=PROVIDER_KEY_PATTERN)
    action: KeeperAction
    status: SessionStatus | None = None
    recovery: RecoveryHealth | None = None
    current_hold: CurrentHoldHealth | None = None
    recovery_blocker: str | None = Field(
        default=None, pattern=r"^[a-z][a-z0-9_]{0,63}$"
    )
    recovery_retry_at: datetime | None = None
    automatic_recovery_action: (
        Literal["retry_article", "wait_for_provider_check", "blocked", "review"] | None
    ) = None
    automatic_recovery_due_at: datetime | None = None
    automatic_recovery_stalled: bool = False
    stale: bool = False
    credential_attempt: bool = False
    reason_code: str | None = None
    #: Ties this line to the run's evidence under the state root, the way the
    #: provider guard already does. Without it a scheduler log names an outcome
    #: with no way back to the trace that explains it.
    diagnostic_id: str | None = Field(default=None, pattern=_DIAGNOSTIC_ID_PATTERN)
    incident_id: str | None = Field(default=None, pattern=r"^incident-[0-9a-f]{24}$")
    renewal_unresolved: bool = False
    #: HTTP legs of this provider refused in the last 24 h while the browser
    #: served (``state/http-challenges``). Set only beside a provider_defense
    #: renewal, where it tells an aging fingerprint from an account problem.
    http_challenges_24h: int | None = Field(default=None, ge=0)
    renewal_revision: int | None = Field(default=None, ge=1, exclude=True)
    session_proof_verified: bool = Field(default=False, exclude=True)

    @property
    def usable(self) -> bool:
        """Whether the provider can serve a request right now."""

        return self.action in _USABLE_ACTIONS and not (
            self.recovery is not None
            and self.recovery.status is not RecoveryStatus.SUCCEEDED
        )

    @property
    def needs_attention(self) -> bool:
        """Whether this outcome requires a person, rather than more waiting."""

        if (
            self.renewal_unresolved
            or self.automatic_recovery_stalled
            or (
                self.action in _ATTENTION_ACTIONS
                and self.action is not KeeperAction.CHECK_FAILED
            )
        ):
            return True
        if self.automatic_recovery_action in {
            "retry_article",
            "wait_for_provider_check",
        }:
            return False
        if self.action in _ATTENTION_ACTIONS:
            return True
        # A cooldown normally means "wait" and is deliberately quiet. Over a
        # session that is no longer verified it does not: the provider is dead
        # until the cooldown ends, and the dead-man's switch would otherwise go
        # green while nothing can serve.
        if self.action is KeeperAction.COOLDOWN and self.status in {
            SessionStatus.REQUIRED,
            SessionStatus.COOLDOWN,
        }:
            return True
        return (
            self.recovery is not None and self.recovery.status is RecoveryStatus.FAILED
        )

    @property
    def overall_state(self) -> KeeperOverallState:
        if self.needs_attention:
            return KeeperOverallState.NEEDS_ATTENTION
        if self.usable:
            return KeeperOverallState.HEALTHY
        return KeeperOverallState.WAITING

    def _action_next_action(self) -> KeeperNextAction:
        if self.reason_code in {
            _VERIFICATION_UNRESOLVED,
            "session_promotion_required",
            _PAID_PROBE_INCONCLUSIVE,
        }:
            return KeeperNextAction.PROVIDER_CHECK_THEN_HEAL
        if self.reason_code == _CREDENTIAL_MINT_NOT_PERMITTED:
            return KeeperNextAction.ALLOW_CREDENTIAL_MINT
        if self.reason_code == _CREDENTIAL_HOST_NOT_READY:
            return KeeperNextAction.REPAIR_KEEPER_READINESS
        if self.action is KeeperAction.HELD:
            return KeeperNextAction.ACKNOWLEDGE_HOLD
        if self.action is KeeperAction.OPERATOR_ACTION_REQUIRED:
            return KeeperNextAction.REVIEW_ACCOUNT
        if self.action is KeeperAction.CHECK_FAILED:
            return KeeperNextAction.REVIEW_PROVIDER
        if self.reason_code == "provider_defense":
            # A challenged renewal plus browser-recovered HTTP reads indicates that
            # the HTTP fingerprint may need repair rather than account replacement.
            if self.http_challenges_24h:
                return KeeperNextAction.UPDATE_HTTP_FINGERPRINT
            return KeeperNextAction.REVIEW_PROVIDER
        return KeeperNextAction.HEAL

    @property
    def next_action(self) -> KeeperNextAction | None:
        if self.automatic_recovery_stalled:
            return KeeperNextAction.REVIEW_RECOVERY
        if self.automatic_recovery_action in {
            "retry_article",
            "wait_for_provider_check",
        }:
            if (
                self.action in _ATTENTION_ACTIONS
                and self.action is not KeeperAction.CHECK_FAILED
            ):
                return self._action_next_action()
            return KeeperNextAction.WAIT_FOR_RECOVERY
        if (
            self.recovery is not None
            and self.recovery.status is RecoveryStatus.PENDING
            and self.recovery.next_attempt_at is not None
            and not self.needs_attention
        ):
            return KeeperNextAction.WAIT_FOR_RECOVERY
        if not self.needs_attention:
            return None
        if self.recovery_blocker == "provider_held":
            return KeeperNextAction.ACKNOWLEDGE_HOLD
        if self.recovery_blocker == "account_action":
            return KeeperNextAction.REVIEW_ACCOUNT
        if self.automatic_recovery_action == "review":
            return KeeperNextAction.REVIEW_RECOVERY
        if self.recovery_blocker in {
            "recovery_budget_spent",
            "recovery_backoff",
            "provider_defense",
            "session_cooldown",
        }:
            return KeeperNextAction.WAIT_FOR_RECOVERY
        if self.recovery_blocker == "review_recovery":
            return KeeperNextAction.REVIEW_RECOVERY
        if self.recovery is not None and self.recovery.status is RecoveryStatus.FAILED:
            if self.recovery_blocker == "ready":
                return KeeperNextAction.HEAL
            return KeeperNextAction.PROVIDER_CHECK_THEN_HEAL
        return self._action_next_action()

    def _action_repair_hint(self) -> str:
        provider = self.provider
        if self.reason_code in {
            _VERIFICATION_UNRESOLVED,
            "session_promotion_required",  # previously persisted outcomes
            _PAID_PROBE_INCONCLUSIVE,
        }:
            # Verify before promoting: an unreadable probe does not establish
            # failed entitlement. A FULL guarded canary requires both complete
            # content and an identity match before a bounded renewal may clear
            # the latch.
            return (
                f"review the retained probe and run ops provider_check("
                f"provider={provider!r}); if healthy, run ops heal("
                f"provider={provider!r}, allow_credential_mint=False). A failed "
                "check alone does not establish an account problem"
            )
        if self.reason_code == _CREDENTIAL_MINT_NOT_PERMITTED:
            return (
                f"permit one bounded credential submission: newsclip auth keep "
                f"{provider} --allow-credential-mint"
            )
        if self.reason_code == _CREDENTIAL_HOST_NOT_READY:
            return (
                f"this host cannot complete {provider}'s login; check "
                f"`newsclip health` for the missing requirement"
            )
        if self.action is KeeperAction.HELD:
            return (
                f"review the hold, then: ops acknowledge_hold("
                f"provider={provider!r}, hold_id=...)"
            )
        if self.action is KeeperAction.OPERATOR_ACTION_REQUIRED:
            # Terminal account/login verdicts are the one class where the
            # owner knows facts the system cannot; never suggest a retry.
            return (
                f"account state changed for {provider} — verify the account "
                f"manually; do not retry the login blindly"
            )
        if self.action is KeeperAction.CHECK_FAILED and self.recovery is not None:
            return "session recovery completed; review the retained article diagnostic"
        if self.action is KeeperAction.CHECK_FAILED:
            # There is no session here to renew, so the usual repairs do not
            # apply and suggesting one would send the reader in a circle. What
            # drifted is the transport, and re-characterizing it by hand is the
            # sanctioned repair (ROADMAP.md, "Reuters transport recovery").
            return (
                f"{provider} has no session to renew; its transport stopped "
                f"serving. Review `newsclip health` and the retained incident, "
                f"then re-characterize and re-pin — do not retry blindly"
            )
        return f"ops heal(provider={provider!r}) after reviewing `newsclip health`"

    @property
    def repair_hint(self) -> str | None:
        """Name the next repair for this outcome, or None when none applies.

        Hints use only the provider key and fixed text; provider responses, error
        details and secrets must never enter notifications."""

        if self.next_action is KeeperNextAction.UPDATE_HTTP_FINGERPRINT:
            return (
                f"{self.provider}'s edge also refused "
                f"{self.http_challenges_24h} HTTP read(s) in 24 h that the "
                "browser served: the session is likely fine and the HTTP "
                "fingerprint has aged. Confirm with ops provider_check, then "
                "upgrade curl-cffi and DEFAULT_HTTP_IMPERSONATION; do not "
                "submit credentials"
            )
        if (
            self.reason_code == "provider_defense"
            and self.next_action is KeeperNextAction.REVIEW_PROVIDER
        ):
            return (
                "review the retained provider challenge and current ops health; "
                "preserve cooldowns and do not repeat credential submissions"
            )
        if self.automatic_recovery_stalled:
            if self.automatic_recovery_action == "wait_for_provider_check":
                return (
                    "the expected scheduled provider check has not arrived; inspect "
                    "the daily monitor and its evidence before retrying the article"
                )
            return (
                "automatic article recovery missed its eligible deadline; "
                "inspect the recovery watcher and keeper"
            )
        if self.automatic_recovery_action in {
            "retry_article",
            "wait_for_provider_check",
        }:
            if (
                self.action in _ATTENTION_ACTIONS
                and self.action is not KeeperAction.CHECK_FAILED
            ):
                return self._action_repair_hint()
            if self.automatic_recovery_action == "retry_article":
                due = (
                    self.automatic_recovery_due_at.isoformat()
                    if self.automatic_recovery_due_at
                    else "the next eligible cycle"
                )
                return (
                    "one credential-free retry of the exact article is scheduled "
                    f"for {due}; "
                    "no manual heal is needed"
                )
            return (
                "waiting for a newer healthy scheduled provider check; the keeper "
                "will consume that proof once to recheck the exact article "
                "without credentials"
            )
        if (
            self.recovery is not None
            and self.recovery.status is RecoveryStatus.PENDING
            and self.recovery.next_attempt_at is not None
            and not self.needs_attention
        ):
            return (
                f"recovery scheduled for {self.recovery.next_attempt_at.isoformat()}; "
                "inspect ops health if it remains pending after that time"
            )
        if not self.needs_attention:
            return None
        provider = self.provider
        if self.recovery_blocker == "provider_held":
            return (
                "inspect ops health and the retained incident; review the exact hold "
                "before acknowledge_hold; heal cannot bypass it"
            )
        if self.recovery_blocker == "account_action":
            return "review the account state in ops health; do not retry credentials"
        if self.automatic_recovery_action == "review":
            return (
                "automatic recovery has stopped; review the retained failure and "
                "allowance history. If a further manual retry is justified, obtain "
                "a newer healthy provider_check and run credential-free heal "
                "within current guards and budgets"
            )
        if self.recovery_blocker in {
            "recovery_budget_spent",
            "recovery_backoff",
            "provider_defense",
            "session_cooldown",
        }:
            until = (
                self.recovery_retry_at.isoformat()
                if self.recovery_retry_at
                else "the restriction is resolved"
            )
            return (
                f"recovery is blocked by {self.recovery_blocker} until {until}; "
                "then inspect ops health and obtain a new healthy provider_check "
                "before heal; the reported failure remains unresolved"
            )
        if self.recovery_blocker == "review_recovery":
            return (
                "inspect ops health and the retained recovery diagnostic; "
                "repair the worker/state failure, then run provider_check; a newer "
                "healthy check permits a bounded credential-free heal"
            )
        if self.recovery_blocker == "ready":
            return (
                f"ops heal(provider={provider!r}, allow_credential_mint=False) "
                "can consume the newer FULL check for one exact-article read"
            )
        if self.recovery is not None and self.recovery.status is RecoveryStatus.FAILED:
            return (
                f"run ops provider_check(provider={provider!r}); if healthy, "
                f"ops heal(provider={provider!r}, allow_credential_mint=False) "
                "can recheck the exact failed article once while budget, "
                "backoff and guards permit"
            )
        return self._action_repair_hint()

    def public_dict(self) -> dict[str, Any]:
        omitted = {
            name
            for name in (
                "recovery",
                "current_hold",
                "recovery_blocker",
                "recovery_retry_at",
                "automatic_recovery_action",
                "automatic_recovery_due_at",
                "incident_id",
            )
            if getattr(self, name) is None
        }
        if self.automatic_recovery_action is None:
            omitted.add("automatic_recovery_stalled")
        if not self.renewal_unresolved:
            omitted.add("renewal_unresolved")
        if self.http_challenges_24h is None:
            omitted.add("http_challenges_24h")
        payload = self.model_dump(mode="json", exclude=omitted)
        payload["overall_state"] = self.overall_state.value
        next_action = self.next_action
        if next_action is not None:
            payload["next_action"] = next_action.value
        hint = self.repair_hint
        if hint is not None:
            payload["repair_hint"] = hint
        return payload


class KeeperPolicy(FrozenModel):
    """Bounds the keeper applies to every provider it services."""

    #: How long a proven session is trusted before it is renewed. Renewal
    #: re-verifies against the provider, so this is also how often a session
    #: that died server-side is discovered.
    max_age_hours: float = Field(default=12, gt=0, le=24 * 30)
    #: How many unattended credential submissions this provider may receive
    #: in a day. Zero disables them entirely.
    credential_attempts_per_day: int = Field(default=1, ge=0, le=10)


class _Guard(Protocol):
    """The keeper may read a hold, plus run the one bounded incident canary.

    It still cannot clear a hold by decision: the canary entry point clears
    only on a FULL check, self-bounds to one canary per provider per 24h in
    the guard store, and leaves every other hold class untouched (R9).
    """

    def peek(self, provider: str) -> ProviderHold | None: ...

    def current_hold_health(self, provider: str) -> CurrentHoldHealth | None: ...

    def last_check(self, provider: str) -> ProviderCheckObservation | None: ...

    def incident_canary_due_at(self, provider: str) -> datetime | None: ...

    def run_incident_review_canary(
        self,
        provider: str,
        check_provider: Callable[[], ProviderCheckResult],
    ) -> GuardResult: ...


class _TransportDrip(Protocol):
    """The slow-drip re-pin, seen from the cycle that hosts it (R8).

    Deliberately narrow: the keeper starts one bounded measurement and never
    reads its verdict. Selecting candidates, counting passes, promoting, and
    parking an exhausted pool all live behind this call.
    """

    def drip(self, provider: str) -> object: ...


class _HttpChallenges(Protocol):
    """Read-only count of HTTP legs refused while the browser served."""

    def count_since(self, provider: str, since: datetime) -> int: ...


class _Outcomes(Protocol):
    """Where every keep verdict is durably recorded for status readers.

    Persisting outcomes is what lets ``session_status`` stop reporting a
    stale "verified" while renewals fail: the reader derives freshness from
    the keeper's last recorded reality instead of trusting the session file
    alone. The keeper reads it back too, so a repeated failure can be told
    apart from a first one across process restarts.
    """

    def record(
        self, result: KeeperResult, *, max_age_hours: float
    ) -> KeeperOutcome: ...

    def load(self, provider: str) -> KeeperOutcome | None: ...

    def issue_observation(self, provider: str) -> int: ...

    def spend_escalation_canary(self, provider: str) -> bool: ...


class _Sessions(Protocol):
    """The narrowest session surface upkeep needs.

    Concrete return models let type checking reject incompatible escalation
    and session-health values at the upkeep boundary.
    """

    def session_status(self, provider_key: str) -> SessionHealth: ...

    def session_lifetime_seconds(self, provider_key: str) -> float | None: ...

    def recovery_generation(self, provider_key: str) -> UUID | None: ...

    def validate_recovery_url(self, provider_key: str, url: str) -> None: ...

    def verify_recovery_article(self, provider_key: str, url: str) -> None: ...

    def verify_recovery_session(self, provider_key: str) -> None: ...

    def defense_contained_until(self, provider_key: str) -> datetime | None: ...

    def defense_pending(self, provider_key: str) -> bool: ...

    def session_recovery_scope(
        self, provider_key: str
    ) -> AbstractContextManager[None]: ...

    def login(
        self,
        provider_key: str,
        *,
        headless: bool = ...,
        allow_credential_mint: bool = ...,
        challenge_mode: ChallengeMode = ...,
    ) -> LoginResult | SessionHealth: ...

    def requires_session_for_provider(self, provider_key: str) -> bool: ...

    def provider_check(self, provider_key: str) -> ProviderCheckResult: ...


class CredentialBudget(AttemptBudget):
    """Application errors and existing ledger paths over shared accounting."""

    def __init__(
        self,
        root: Path,
        *,
        utc_now: Callable[[], datetime],
        lock_timeout_seconds: float = 5,
    ) -> None:
        super().__init__(
            root,
            utc_now=utc_now,
            lock_timeout_seconds=lock_timeout_seconds,
            error_type=PersistenceError,
            label="session keeper budget",
        )

    def _path(self, provider: str) -> Path:
        if not is_provider_key(provider):
            raise PersistenceError("session keeper provider key is invalid")
        return self.root / f"{provider}.json"

    def reserve(
        self,
        key: str,
        *,
        limit: int,
        allow: Callable[[], bool] | None = None,
    ) -> bool:
        self._limit(limit)
        with self._locked(key):
            if allow is not None and not allow():
                return False
            now = self._now()
            recorded = self._load(key)
            retained = [moment for moment in recorded if moment > now - self._window]
            if len(retained) >= limit:
                if retained != recorded:
                    self._write(key, retained)
                return False
            retained.append(now)
            self._write(key, retained)
            return True


def _invoke_clear_session_evidence(
    clear_fn: Callable[..., Any],
    provider: str,
    *,
    hold_id: str,
    should_clear: Callable[[Any], bool],
) -> Any:
    try:
        return clear_fn(provider, hold_id=hold_id, should_clear=should_clear)
    except TypeError as error:
        if "should_clear" not in str(error):
            raise
        return clear_fn(provider, hold_id=hold_id)


_CONNECTION_BLOCKERS = frozenset({"connection_interactive", "connection_disconnected"})


@dataclass
class _DispatchTracker:
    login_dispatched: bool = False
    renewal_revision: int | None = None


class SessionKeeper:
    """Decide and perform one bounded upkeep step for one provider."""

    def __init__(
        self,
        *,
        guard: _Guard,
        sessions: _Sessions,
        budget: CredentialBudget,
        readiness_probe: Callable[[str], ProviderReadiness | None],
        policy: KeeperPolicy,
        utc_now: Callable[[], datetime],
        diagnostic_id: str | None = None,
        outcomes: _Outcomes | None = None,
        recovery_store: RecoveryStore | None = None,
        transport_pins: _TransportDrip | None = None,
        http_challenges: _HttpChallenges | None = None,
        session_lifetimes: SessionLifetimeStore | None = None,
        challenge_mode: ChallengeMode = ChallengeMode.AUTO,
    ) -> None:
        self._guard = guard
        self._sessions = sessions
        self._budget = budget
        self._readiness_probe = readiness_probe
        self._policy = policy
        self._utc_now = utc_now
        self._diagnostic_id = diagnostic_id
        self._outcomes = outcomes
        self._recovery_store = recovery_store
        self._challenge_mode = challenge_mode
        # Optional: the deployment injects it, tests mostly do not. Absent,
        # the watch behaves exactly as it did before R8.
        self._transport_pins = transport_pins
        self._http_challenges = http_challenges
        self._session_lifetimes = session_lifetimes

    def _result(
        self,
        *,
        provider: str,
        action: KeeperAction,
        status: SessionStatus | None = None,
        stale: bool = False,
        credential_attempt: bool = False,
        reason_code: str | None = None,
        incident_id: str | None = None,
        renewal_revision: int | None = None,
    ) -> KeeperResult:
        """Build one result, always carrying the run's evidence reference."""

        return KeeperResult(
            provider=provider,
            action=action,
            status=status,
            stale=stale,
            credential_attempt=credential_attempt,
            reason_code=reason_code,
            diagnostic_id=self._diagnostic_id,
            incident_id=incident_id,
            renewal_revision=renewal_revision,
        )

    def keep(
        self,
        provider: str,
        *,
        allow_credential_mint: bool,
        ignore_escalation: bool = False,
        recovery_only: bool = False,
        reconcile_failed_recovery: bool = False,
    ) -> KeeperResult:
        store = self._recovery_store
        try:
            with store.operation(provider) if store is not None else nullcontext():
                recovery = self._recover(
                    provider,
                    allow_credential_mint=allow_credential_mint,
                    scheduled=not recovery_only,
                    reconcile_failed=reconcile_failed_recovery,
                )
                if recovery is not None:
                    return self._with_recovery(provider, recovery)
                if recovery_only:
                    return self._with_recovery(
                        provider,
                        self._result(provider=provider, action=KeeperAction.IDLE),
                    )
                result = self._keep(
                    provider,
                    allow_credential_mint=allow_credential_mint,
                    ignore_escalation=ignore_escalation,
                )
                result = self._record(result)
                return self._with_recovery(provider, result)
        except (RecoveryBusyError, ProviderGuardBusyError):
            # A guarded check in flight owns the provider's guard lock. That
            # is contention, like a competing keeper, not a worker failure:
            # reporting it as persistence would park recovery for review.
            return self._result(provider=provider, action=KeeperAction.BUSY)

    def _record(self, result: KeeperResult) -> KeeperResult:
        if self._outcomes is not None:
            outcome = self._outcomes.record(
                result, max_age_hours=self._policy.max_age_hours
            )
            if result.renewal_revision is not None:
                decision = outcome.renewal_decision(result.renewal_revision)
                health = self._sessions.session_status(result.provider)
                status = health.status
                if (
                    decision is RenewalDecision.VERIFIED
                    and status is SessionStatus.VERIFIED
                ):
                    if (
                        result.session_proof_verified
                        and result.action is not KeeperAction.RENEWED
                    ):
                        return result.model_copy(
                            update={"status": status, "session_proof_verified": True}
                        )
                    return self._result(
                        provider=result.provider,
                        action=KeeperAction.RENEWED,
                        status=status,
                        credential_attempt=result.credential_attempt,
                    ).model_copy(update={"session_proof_verified": True})
                if (
                    status is SessionStatus.OPERATOR_ACTION
                    and _reason_code_value(health.failure_reason_code)
                    == "connection_interactive"
                ) or self._is_connection_interactive(result.provider, health):
                    return self._result(
                        provider=result.provider,
                        action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                        status=SessionStatus.OPERATOR_ACTION,
                        credential_attempt=result.credential_attempt,
                        reason_code="connection_interactive",
                    ).model_copy(
                        update={
                            "session_proof_verified": (
                                decision is RenewalDecision.VERIFIED
                                and result.session_proof_verified
                            )
                        }
                    )
                blocked = self._connection_blocker_result(result.provider)
                if (
                    blocked is not None
                    and blocked.reason_code != "connection_interactive"
                ):
                    return blocked.model_copy(
                        update={"credential_attempt": result.credential_attempt}
                    )
                # A newer uncommitted observation also invalidates old proof.
                # Preserve an actual failure result; never copy a presentation
                # action such as FRESH or CHECKED as renewal authority.
                if (
                    decision is RenewalDecision.UNRESOLVED
                    and not result.session_proof_verified
                ):
                    return result
                return self._result(
                    provider=result.provider,
                    action=KeeperAction.RENEWAL_FAILED,
                    status=status,
                    credential_attempt=result.credential_attempt,
                    reason_code=outcome.renewal_reason_code or _VERIFICATION_UNRESOLVED,
                    incident_id=outcome.incident_id,
                )
        return result

    def inspect_recovery(self, provider: str) -> KeeperResult:
        """Read current eligibility without renewal, migration or provider I/O."""
        return self._with_recovery(
            provider, self._result(provider=provider, action=KeeperAction.IDLE)
        )

    def _recovery_restriction(
        self, record: RecoveryRecord, *, require_proof: bool = True
    ) -> tuple[str | None, datetime | None]:
        """Guard and proof eligibility, shared by heal and its public result."""
        store = self._recovery_store
        assert store is not None
        provider = record.provider
        contained = self._sessions.defense_contained_until(provider)
        if contained is not None and contained > self._utc_now():
            return "provider_defense", contained
        if self._guard.peek(provider) is not None:
            return "provider_held", None
        if self._sessions.defense_pending(provider):
            return "provider_defense", None
        health = self._sessions.session_status(provider)
        if health.status is SessionStatus.OPERATOR_ACTION:
            return "account_action", None
        if (
            health.retry_not_before is not None
            and health.retry_not_before > self._utc_now()
        ):
            return "recovery_backoff", health.retry_not_before
        observation = self._guard.last_check(provider)
        checked_at = (
            observation.checked_at
            if observation is not None and observation.check.ok
            else None
        )
        blocker = store.reconciliation_blocker(
            record, verified_check_at=checked_at, require_proof=require_proof
        )
        if blocker == "provider_check_required" and record.health.reason in {
            "recovery_worker_failed",
            "interrupted_reconciliation",
            "persistence",
            "unclassified",
        }:
            return "review_recovery", None
        retry_at = (
            record.health.budget_reset_at
            if blocker == "recovery_budget_spent"
            else record.not_before
            if blocker == "recovery_backoff"
            else None
        )
        return blocker, retry_at

    def _automatic_recovery(self, record: RecoveryRecord) -> dict[str, Any]:
        """One read-only plan used for scheduling and public diagnostics."""
        store = self._recovery_store
        assert store is not None
        if record.health.status is RecoveryStatus.SUCCEEDED:
            return {}
        pending_read = (
            record.health.status is RecoveryStatus.PENDING
            and record.reconciliation_started
        )
        running_read = (
            record.health.status is RecoveryStatus.RUNNING
            and record.reconciliation_started
        )
        transient = record.health.reason in RETRYABLE_READ_FAILURES
        if (
            not pending_read
            and not running_read
            and (
                not store.automatic_retry_available(record)
                or not (
                    transient
                    or record.health.reason
                    in {"content_not_full", _CREDENTIAL_BUDGET_SPENT}
                )
            )
        ):
            return (
                {"automatic_recovery_action": "review"}
                if record.health.status is RecoveryStatus.FAILED
                else {}
            )
        blocker, retry_at = self._recovery_restriction(
            record, require_proof=not (transient or pending_read or running_read)
        )
        if blocker in {
            "provider_held",
            "account_action",
            "provider_defense",
            "review_recovery",
        }:
            return {"automatic_recovery_action": "blocked"}
        observation = self._guard.last_check(record.provider)
        proof_retry = not (transient or pending_read or running_read)
        if proof_retry and not store.valid_reconciliation_proof(
            record,
            observation.checked_at
            if observation is not None and observation.check.ok
            else None,
        ):
            # A spent login budget can mean the session is still dead.
            # Keep reporting the failure until a newer FULL check succeeds.
            if record.health.reason == _CREDENTIAL_BUDGET_SPENT:
                return {"automatic_recovery_action": "review"}
            # Missing monitor activity has a bounded expectation. A newer
            # failed observation is an unmet dependency, not a stuck worker.
            floor = record.last_failed_at or record.health.requested_at
            due = (
                floor + timedelta(hours=25)
                if observation is None
                or observation.checked_at <= floor
                or observation.checked_at > self._utc_now()
                else None
            )
            if due is not None and retry_at is not None:
                due = max(due, retry_at)
            return {
                "automatic_recovery_action": "wait_for_provider_check",
                "automatic_recovery_due_at": due,
                "automatic_recovery_stalled": due is not None
                and self._utc_now() > due + timedelta(minutes=16)
                and blocker not in {"recovery_budget_spent", "recovery_backoff"},
            }
        due = store.retry_not_before(record)
        if retry_at is not None:
            due = max(due, retry_at)
        if proof_retry and observation is not None:
            due = max(due, observation.checked_at)
        grace = timedelta(minutes=76 if proof_retry else 16)
        if running_read and record.health.recent_attempts:
            due = record.health.recent_attempts[-1].started_at
        return {
            "automatic_recovery_action": "retry_article",
            "automatic_recovery_due_at": due,
            "automatic_recovery_stalled": self._utc_now() > due + grace
            and (blocker is None or running_read),
        }

    def _with_recovery(self, provider: str, result: KeeperResult) -> KeeperResult:
        result = result.model_copy(
            update={"current_hold": self._guard.current_hold_health(provider)}
        )
        result = self._with_http_challenges(
            provider, self._with_renewal(provider, result)
        )
        store = self._recovery_store
        record = store.load(provider) if store is not None else None
        if record is None:
            return result
        update: dict[str, Any] = {"recovery": record.health}
        if record.health.status is RecoveryStatus.FAILED:
            blocker, retry_at = self._recovery_restriction(record)
            update.update(
                recovery_blocker=blocker or "ready", recovery_retry_at=retry_at
            )
        update.update(self._automatic_recovery(record))
        return result.model_copy(update=update)

    def _with_http_challenges(
        self, provider: str, result: KeeperResult
    ) -> KeeperResult:
        """Attach recent refused HTTP reads to a provider_defense outcome.

        Read-only and best effort: an unreadable log leaves the outcome as it
        was (review_provider), never hides it.
        """
        if self._http_challenges is None or result.reason_code != "provider_defense":
            return result
        try:
            count = self._http_challenges.count_since(
                provider, self._utc_now() - timedelta(days=1)
            )
        except PersistenceError:
            return result
        return result.model_copy(update={"http_challenges_24h": count})

    def _with_renewal(self, provider: str, result: KeeperResult) -> KeeperResult:
        """Project the same unresolved renewal and eligibility in both interfaces."""
        if self._outcomes is not None and result.action in {
            KeeperAction.FRESH,
            KeeperAction.CHECKED,
            KeeperAction.RENEWED,
            KeeperAction.IDLE,
        }:
            outcome = self._outcomes.load(provider)
            if outcome is not None and outcome.consecutive_renewal_failures:
                result = result.model_copy(
                    update={
                        "renewal_unresolved": True,
                        "reason_code": outcome.renewal_reason_code
                        or outcome.reason_code,
                        "incident_id": outcome.incident_id,
                    }
                )
        if not result.renewal_unresolved:
            return result
        blocker, retry_at = self._renewal_blocker(provider)
        return result.model_copy(
            update={"recovery_blocker": blocker, "recovery_retry_at": retry_at}
        )

    def _renewal_blocker(
        self, provider: str, *, distinguish_interactive: bool = False
    ) -> tuple[str | None, datetime | None]:
        """Current brakes on using renewal proof, without claiming any budget."""
        if self._guard.peek(provider) is not None:
            return "provider_held", None
        health = self._sessions.session_status(provider)
        if health.status is SessionStatus.OPERATOR_ACTION:
            if (
                distinguish_interactive
                and _reason_code_value(health.failure_reason_code)
                == "connection_interactive"
            ):
                return "connection_interactive", None
            return "account_action", None
        contained = self._sessions.defense_contained_until(provider)
        if self._sessions.defense_pending(provider) or (
            contained is not None and contained > self._utc_now()
        ):
            return "provider_defense", contained
        if health.status is SessionStatus.COOLDOWN and not self._cooldown_elapsed(
            health
        ):
            return "session_cooldown", health.retry_not_before
        return None, None

    def _held_recovery_not_before(
        self, provider: str, hold: object, now: datetime
    ) -> datetime:
        """When a hold-blocked recovery request should next be reconsidered.

        A short-lived watcher cannot clear the hold. Wait at least one scheduled
        keeper cycle, which re-reads it, or until the next permitted incident-review
        canary. An operator acknowledgement can also allow the cycle to proceed."""
        until = now + _HELD_RECOVERY_RECHECK
        if getattr(hold, "action", None) is GuardAction.INCIDENT_REVIEW_REQUIRED:
            due_at = self._guard.incident_canary_due_at(provider)
            if due_at is not None:
                until = max(until, due_at)
        return until

    @staticmethod
    def _health_connection_blocker(health: SessionHealth | None) -> str | None:
        if health is None or health.status is not SessionStatus.OPERATOR_ACTION:
            return None
        reason = _reason_code_value(health.failure_reason_code)
        return reason if reason in _CONNECTION_BLOCKERS else None

    def _is_connection_interactive(
        self, provider: str, health: SessionHealth | None = None
    ) -> bool:
        blocker_fn = getattr(self._sessions, "maintenance_blocker", None)
        if callable(blocker_fn):
            return blocker_fn(provider) == "connection_interactive"
        if health is None:
            health = self._sessions.session_status(provider)
        return self._health_connection_blocker(health) == "connection_interactive"

    def _interactive_recovery_not_before(
        self, provider: str, now: datetime
    ) -> datetime:
        controls = getattr(self._sessions, "connection_controls", None)
        if controls is None:
            manager_fn = getattr(self._sessions, "_session_manager", None)
            if callable(manager_fn):
                with suppress(Exception):
                    controls = getattr(manager_fn(), "connection_controls", None)
        status_fn = getattr(controls, "status", None) if controls is not None else None
        if callable(status_fn):
            with suppress(Exception):
                state = status_fn(provider)
                human_until = (
                    state.get("human_until") if isinstance(state, dict) else None
                )
                if isinstance(human_until, (int, float)) and math.isfinite(human_until):
                    candidate = datetime.fromtimestamp(human_until, tz=UTC)
                    if candidate > now:
                        return min(
                            max(candidate, now + _INTERACTIVE_RECOVERY_MIN_DEFER),
                            now + _INTERACTIVE_RECOVERY_MAX_DEFER,
                        )
        return now + _INTERACTIVE_RECOVERY_DEFAULT_DEFER

    def _defer_interactive_recovery(
        self,
        provider: str,
        *,
        before_claim: RecoveryRecord | None = None,
        interrupted_running: bool = True,
    ) -> KeeperResult:
        store = self._recovery_store
        assert store is not None
        until = self._interactive_recovery_not_before(provider, self._utc_now())
        if before_claim is not None:
            store.defer_before_dispatch(
                provider,
                previous=before_claim,
                until=until,
                reason="connection_interactive",
            )
        else:
            store.defer(
                provider,
                until=until,
                reason="connection_interactive",
                interrupted_running=interrupted_running,
            )
        return self._result(
            provider=provider,
            action=KeeperAction.COOLDOWN,
            reason_code="connection_interactive",
        )

    def _recover(
        self,
        provider: str,
        *,
        allow_credential_mint: bool,
        scheduled: bool,
        reconcile_failed: bool,
    ) -> KeeperResult | None:
        store = self._recovery_store
        if store is None:
            return None
        pending = store.refresh(provider)
        if pending is None or pending.health.status is RecoveryStatus.SUCCEEDED:
            return None
        hold = self._guard.peek(provider)
        if pending.health.status is RecoveryStatus.FAILED:
            if reconcile_failed:
                if self._recovery_restriction(pending)[0] is not None:
                    return None
                observation = self._guard.last_check(provider)
                if observation is None or not observation.check.ok:
                    return None
                record = store.claim_verified_reconciliation(
                    provider,
                    self._diagnostic_id,
                    verified_check_at=observation.checked_at,
                )
            else:
                plan = self._automatic_recovery(pending)
                if plan.get("automatic_recovery_action") == "blocked":
                    if store.automatic_retry_due(pending) is not None:
                        store.defer_read_retry(
                            provider, until=self._utc_now() + timedelta(minutes=20)
                        )
                    return None
                due = plan.get("automatic_recovery_due_at")
                if (
                    plan.get("automatic_recovery_action") == "retry_article"
                    and due is not None
                    and due > self._utc_now()
                    and store.automatic_retry_due(pending) is not None
                ):
                    store.defer_read_retry(provider, until=due)
                if (
                    plan.get("automatic_recovery_action") != "retry_article"
                    or due is None
                    or due > self._utc_now()
                ):
                    return None
                if pending.health.reason in RETRYABLE_READ_FAILURES:
                    record = store.claim_read_retry(provider, self._diagnostic_id)
                elif scheduled:
                    observation = self._guard.last_check(provider)
                    if observation is None or not observation.check.ok:
                        return None
                    record = store.claim_verified_reconciliation(
                        provider,
                        self._diagnostic_id,
                        verified_check_at=observation.checked_at,
                        automatic=True,
                    )
                else:
                    return None
            if record is None:
                return None
            # A successful guarded canary proves the current authority can
            # serve FULL content. Recheck only the original URL; never turn
            # this evidence into permission to submit credentials.
            return self._execute_recovery(
                record,
                allow_credential_mint=False,
                before_claim=pending,
            )
        if (
            scheduled
            and getattr(hold, "action", None) is GuardAction.INCIDENT_REVIEW_REQUIRED
            and not pending.reconciliation_started
        ):
            if self._is_connection_interactive(provider):
                return self._defer_interactive_recovery(provider)
            blocked = self._connection_blocker_result(provider)
            if blocked is not None:
                return blocked
            # A queued request must not suppress the existing bounded canary
            # that can clear this hold. The 30-second watcher never runs it.
            result = self._incident_review_canary(provider)
            self._record(result)
            return result
        now = self._utc_now()
        if (
            pending.health.status is RecoveryStatus.PENDING
            and pending.health.session_verified
            and pending.not_before <= now
            and (
                pending.health.next_attempt_at is None
                or pending.health.next_attempt_at <= now
                or (scheduled and pending.health.reason == "provider_held")
            )
            and hold is not None
            and getattr(hold, "action", None) in SESSION_EVIDENCE_ACTIONS
        ):
            hold_id = getattr(hold, "hold_id", None)
            occurred_at = getattr(hold, "occurred_at", None)
            clear_fn = getattr(self._guard, "clear_session_evidence", None)
            health = self._sessions.session_status(provider)
            if self._is_connection_interactive(provider, health):
                return self._defer_interactive_recovery(provider)
            connection_blocked = self._connection_blocker_result(provider)
            if connection_blocked is not None:
                if connection_blocked.reason_code == "connection_interactive":
                    return self._defer_interactive_recovery(provider)
                final = store.finish(
                    pending, reason="account_action", session_verified=True
                )
                return self._result(
                    provider=provider, action=KeeperAction.OPERATOR_ACTION_REQUIRED
                ).model_copy(update={"recovery": final.health})
            proof_ordered = True
            if self._outcomes is not None:
                outcome = self._outcomes.load(provider)
                proof_ordered = (
                    pending.verified_renewal_revision is not None
                    and outcome is not None
                    and outcome.renewal_decision(pending.verified_renewal_revision)
                    is RenewalDecision.VERIFIED
                )

            verified_revision = pending.verified_renewal_revision
            deferred_clear_blocker: list[str] = []

            def _can_clear_deferred_hold(current_hold: Any) -> bool:
                current_health = self._sessions.session_status(provider)
                health_blocker = self._health_connection_blocker(current_health)
                if health_blocker == "connection_interactive" or (
                    self._is_connection_interactive(provider, current_health)
                ):
                    deferred_clear_blocker.append("connection_interactive")
                    return False
                if health_blocker is not None:
                    deferred_clear_blocker.append(health_blocker)
                    return False
                current_blocked = self._connection_blocker_result(provider)
                if current_blocked is not None:
                    deferred_clear_blocker.append(
                        current_blocked.reason_code or "account_action"
                    )
                    return False
                if self._outcomes is not None:
                    current_outcome = self._outcomes.load(provider)
                    if (
                        verified_revision is None
                        or current_outcome is None
                        or current_outcome.renewal_decision(verified_revision)
                        is not RenewalDecision.VERIFIED
                    ):
                        return False
                current_occurred_at = getattr(current_hold, "occurred_at", None)
                return (
                    current_health.status is SessionStatus.VERIFIED
                    and isinstance(current_occurred_at, datetime)
                    and isinstance(current_health.last_verified_at, datetime)
                    and current_occurred_at <= current_health.last_verified_at
                )

            if (
                callable(clear_fn)
                and isinstance(hold_id, str)
                and pending.verified_hold_id is not None
                and hold_id == pending.verified_hold_id
                and proof_ordered
                and health.status is SessionStatus.VERIFIED
                and isinstance(occurred_at, datetime)
                and isinstance(health.last_verified_at, datetime)
                and occurred_at <= health.last_verified_at
            ):
                try:
                    cleared = _invoke_clear_session_evidence(
                        clear_fn,
                        provider,
                        hold_id=hold_id,
                        should_clear=_can_clear_deferred_hold,
                    )
                except ProviderGuardBusyError:
                    store.defer(
                        provider,
                        until=now + _INTERACTIVE_RECOVERY_MIN_DEFER,
                        reason="provider_guard_busy",
                    )
                    return self._result(
                        provider=provider,
                        action=KeeperAction.COOLDOWN,
                        reason_code="provider_guard_busy",
                    )
                except ProviderGuardPersistenceError as error:
                    final = store.finish(
                        pending,
                        reason=_failure_reason(error),
                        session_verified=True,
                    )
                    return self._result(
                        provider=provider,
                        action=KeeperAction.CHECK_FAILED,
                        reason_code=final.health.reason,
                    ).model_copy(update={"recovery": final.health})
                if cleared is None:
                    if deferred_clear_blocker:
                        refused = deferred_clear_blocker[-1]
                        if refused == "connection_interactive":
                            return self._defer_interactive_recovery(provider)
                        final = store.finish(
                            pending, reason="account_action", session_verified=True
                        )
                        return self._result(
                            provider=provider,
                            action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                        ).model_copy(update={"recovery": final.health})
                    if self._is_connection_interactive(provider):
                        return self._defer_interactive_recovery(provider)
                    post_blocked = self._connection_blocker_result(provider)
                    if post_blocked is not None:
                        if post_blocked.reason_code == "connection_interactive":
                            return self._defer_interactive_recovery(provider)
                        final = store.finish(
                            pending, reason="account_action", session_verified=True
                        )
                        return self._result(
                            provider=provider,
                            action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                        ).model_copy(update={"recovery": final.health})
                hold = self._guard.peek(provider)
        blocked_by_hold = hold is not None and (
            pending.reconciliation_started
            or getattr(hold, "action", None) not in SESSION_EVIDENCE_ACTIONS
        )
        if (
            scheduled
            and not blocked_by_hold
            and pending.health.status is RecoveryStatus.PENDING
            and pending.health.reason == "provider_held"
            and pending.health.next_attempt_at is not None
            and pending.health.next_attempt_at > now
        ):
            # The hold that deferred the watcher is gone (or now names this
            # renewal as its remedy). The scheduled cycle owns that re-read,
            # so the watcher's long deferral never delays recovery past it.
            pending = store.release_hold_deferral(provider) or pending
        if pending.health.status is RecoveryStatus.PENDING and (
            pending.health.next_attempt_at is not None
            and pending.health.next_attempt_at > now
        ):
            return self._result(provider=provider, action=KeeperAction.COOLDOWN)
        # Guards precede claim: a denied action consumes no recovery attempt.
        if blocked_by_hold:
            store.defer(
                provider,
                until=self._held_recovery_not_before(provider, hold, now),
                reason="provider_held",
            )
            return self._result(provider=provider, action=KeeperAction.HELD)
        contained = self._sessions.defense_contained_until(provider)
        if contained is not None and contained > now:
            store.defer(provider, until=contained, reason="provider_defense")
            return self._result(provider=provider, action=KeeperAction.COOLDOWN)
        if self._sessions.defense_pending(provider) and pending.reconciliation_started:
            store.defer(
                provider, until=now + timedelta(minutes=20), reason="provider_defense"
            )
            return self._result(provider=provider, action=KeeperAction.COOLDOWN)
        if self._sessions.defense_pending(provider) and (
            hold is None
            or getattr(hold, "action", None) not in SESSION_EVIDENCE_ACTIONS
        ):
            if self._is_connection_interactive(provider):
                return self._defer_interactive_recovery(provider)
            blocked = self._connection_blocker_result(provider)
            if blocked is not None:
                return blocked
            return self._defense_canary(provider)
        # Session-evidence remedies proceed through the normal durable claim:
        # it preserves the request's warm-only vs credential-required boundary.
        health = self._sessions.session_status(provider)
        if self._is_connection_interactive(provider, health):
            return self._defer_interactive_recovery(provider)
        if (
            health.status is SessionStatus.OPERATOR_ACTION
            and _reason_code_value(health.failure_reason_code)
            == "connection_interactive"
        ):
            # Interactive window closed between session_status() and
            # maintenance_blocker(); re-read status instead of turning the
            # stale interactive state into a permanent account_action.
            health = self._sessions.session_status(provider)
            if self._is_connection_interactive(provider, health) or (
                health.status is SessionStatus.OPERATOR_ACTION
                and _reason_code_value(health.failure_reason_code)
                == "connection_interactive"
            ):
                return self._defer_interactive_recovery(provider)
        if health.status is SessionStatus.OPERATOR_ACTION:
            final = store.finish(pending, reason="account_action")
            return self._result(
                provider=provider, action=KeeperAction.OPERATOR_ACTION_REQUIRED
            ).model_copy(update={"recovery": final.health})
        if health.status is SessionStatus.COOLDOWN and not self._cooldown_elapsed(
            health
        ):
            if health.retry_not_before is not None:
                store.defer(
                    provider, until=health.retry_not_before, reason="session_cooldown"
                )
            return self._result(provider=provider, action=KeeperAction.COOLDOWN)
        record = store.claim(provider, self._diagnostic_id)
        if record is None:
            settled = store.load(provider)
            if (
                settled is not None
                and settled.health.status is RecoveryStatus.SUCCEEDED
            ):
                return self._result(
                    provider=provider, action=KeeperAction.CHECKED
                ).model_copy(update={"recovery": settled.health})
            if settled is not None and settled.health.status is RecoveryStatus.PENDING:
                return self._result(provider=provider, action=KeeperAction.COOLDOWN)
            return self._result(
                provider=provider,
                action=KeeperAction.RENEWAL_FAILED,
                reason_code=settled.health.reason
                if settled
                else "recovery_unavailable",
            )
        return self._execute_recovery(
            record,
            allow_credential_mint=allow_credential_mint,
            before_claim=pending,
        )

    def _execute_recovery(
        self,
        record: RecoveryRecord,
        *,
        allow_credential_mint: bool,
        before_claim: RecoveryRecord | None = None,
    ) -> KeeperResult:
        store = self._recovery_store
        assert store is not None
        provider = record.provider
        session_verified = record.health.session_verified
        session_verified_this_attempt = False
        result: KeeperResult | None = None
        reading_article = False
        article_dispatched_this_attempt = False
        tracker = _DispatchTracker()
        read_only = record.reconciliation_started
        pre_hold_id: str | None = None

        def _did_dispatch() -> bool:
            return (
                article_dispatched_this_attempt
                or tracker.login_dispatched
                or session_verified_this_attempt
            )

        def _revision_proof_verified(revision: int | None) -> bool:
            if revision is None or self._outcomes is None:
                return False
            outcome = self._outcomes.load(provider)
            return (
                outcome is not None
                and outcome.renewal_decision(revision) is RenewalDecision.VERIFIED
            )

        def _renewal_proof_verified(keeper_result: KeeperResult) -> bool:
            if keeper_result.session_proof_verified:
                return True
            return _revision_proof_verified(keeper_result.renewal_revision)

        def _persist_session_verified(renewal_revision: int | None) -> None:
            nonlocal record, session_verified, session_verified_this_attempt
            session_verified = True
            session_verified_this_attempt = True
            if renewal_revision is not None or pre_hold_id is not None:
                store.session_verified(
                    record,
                    renewal_revision=renewal_revision,
                    hold_id=pre_hold_id,
                )
            else:
                store.session_verified(record)
            record = record.model_copy(
                update={
                    "verified_renewal_revision": (
                        renewal_revision
                        if renewal_revision is not None
                        else record.verified_renewal_revision
                    ),
                    "verified_hold_id": (
                        pre_hold_id
                        if pre_hold_id is not None
                        else record.verified_hold_id
                    ),
                    "health": record.health.model_copy(
                        update={"session_verified": True}
                    ),
                }
            )

        def _clear_pre_hold_if_present(renewal_revision: int | None) -> str | None:
            if not isinstance(pre_hold_id, str):
                return None

            refusal_reason: list[str] = []

            def _can_clear_pre_hold(current_hold: Any) -> bool:
                current_health = self._sessions.session_status(provider)
                health_blocker = self._health_connection_blocker(current_health)
                if health_blocker == "connection_interactive" or (
                    self._is_connection_interactive(provider, current_health)
                ):
                    refusal_reason.append("connection_interactive")
                    return False
                if health_blocker is not None:
                    refusal_reason.append(health_blocker)
                    return False
                current_blocked = self._connection_blocker_result(provider)
                if current_blocked is not None:
                    refusal_reason.append(
                        current_blocked.reason_code or "account_action"
                    )
                    return False
                if self._outcomes is not None and not _revision_proof_verified(
                    renewal_revision
                ):
                    return False
                if current_health.status is not SessionStatus.VERIFIED:
                    return False
                if current_hold is not None:
                    current_occurred_at = getattr(current_hold, "occurred_at", None)
                    if (
                        not isinstance(current_occurred_at, datetime)
                        or not isinstance(current_health.last_verified_at, datetime)
                        or current_occurred_at > current_health.last_verified_at
                    ):
                        return False
                return True

            post_hold = self._guard.peek(provider)
            if (
                post_hold is not None
                and getattr(post_hold, "hold_id", None) == pre_hold_id
            ):
                if not _can_clear_pre_hold(post_hold):
                    return refusal_reason[-1] if refusal_reason else None
                clear_fn = getattr(self._guard, "clear_session_evidence", None)
                if callable(clear_fn):
                    cleared = _invoke_clear_session_evidence(
                        clear_fn,
                        provider,
                        hold_id=pre_hold_id,
                        should_clear=_can_clear_pre_hold,
                    )
                    if cleared is None and refusal_reason:
                        return refusal_reason[-1]
            return None

        article_block_reason: list[str] = []

        def _allow_article_dispatch() -> bool:
            if self._is_connection_interactive(provider):
                article_block_reason.append("connection_interactive")
                return False
            blocked = self._connection_blocker_result(provider)
            if blocked is not None:
                article_block_reason.append(blocked.reason_code or "account_action")
                return False
            return True

        def _blocked_before_article_dispatch(*, allow_refund: bool) -> KeeperResult:
            reason = (
                article_block_reason[-1]
                if article_block_reason
                else (
                    "connection_interactive"
                    if self._is_connection_interactive(provider)
                    else "account_action"
                )
            )
            if reason == "connection_interactive":
                unstarted = (
                    before_claim if allow_refund and not _did_dispatch() else None
                )
                return self._defer_interactive_recovery(
                    provider,
                    before_claim=unstarted,
                    interrupted_running=False,
                )
            final = store.finish(
                record,
                reason="account_action",
                session_verified=session_verified,
            )
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
            ).model_copy(update={"recovery": final.health})

        try:
            if self._is_connection_interactive(provider):
                return self._defer_interactive_recovery(
                    provider,
                    before_claim=before_claim,
                    interrupted_running=False,
                )
            self._sessions.validate_recovery_url(provider, str(record.url))
            current = self._sessions.recovery_generation(provider)
            read_only = read_only or (
                current is not None and current != record.generation_id
            )
            if self._is_connection_interactive(provider):
                return self._defer_interactive_recovery(
                    provider,
                    before_claim=before_claim,
                    interrupted_running=False,
                )
            hold = self._guard.peek(provider)
            pre_hold_id = (
                getattr(hold, "hold_id", None)
                if getattr(hold, "action", None) in SESSION_EVIDENCE_ACTIONS
                else None
            )
            defense_scoped = (
                not record.session_required
                and not read_only
                and self._sessions.requires_session_for_provider(provider)
                and self._sessions.defense_pending(provider)
                and getattr(hold, "action", None) in SESSION_EVIDENCE_ACTIONS
            )
            scope = (
                self._sessions.session_recovery_scope(provider)
                if defense_scoped
                else nullcontext()
            )
            with scope:
                if not record.session_required or read_only:
                    if self._is_connection_interactive(provider):
                        unstarted = None if _did_dispatch() else before_claim
                        return self._defer_interactive_recovery(
                            provider,
                            before_claim=unstarted,
                            interrupted_running=False,
                        )
                    has_newer_generation = (
                        current is not None
                        and current != record.article_dispatched_generation_id
                    )
                    has_newer_verified_session = session_verified and (
                        not record.article_dispatched_session_verified
                        or (
                            record.verified_renewal_revision is not None
                            and record.verified_renewal_revision
                            != record.article_dispatched_renewal_revision
                        )
                    )
                    if (
                        record.article_dispatched
                        and read_only
                        and not has_newer_generation
                        and not has_newer_verified_session
                    ):
                        # Exact-URL verification already dispatched for this
                        # session evidence; never replay without newer evidence.
                        raise SessionRequiredError("session_required")
                    # A teaser is content evidence, not a request to renew. Let
                    # the ordinary identity/FULL contract prove this exact URL.
                    # Reconciliation never replays an interrupted login, even if
                    # the read now establishes session loss.
                    try:
                        marked = store.mark_article_dispatched(
                            record,
                            allow=_allow_article_dispatch,
                            generation_id=current,
                            session_verified=session_verified,
                            renewal_revision=record.verified_renewal_revision,
                        )
                        if marked is None:
                            return _blocked_before_article_dispatch(allow_refund=True)
                        record = marked
                        article_dispatched_this_attempt = True
                        reading_article = True
                        self._sessions.verify_recovery_article(
                            provider, str(record.url)
                        )
                    except SessionRequiredError as error:
                        reading_article = False
                        if _reason_code(error) == "connection_interactive":
                            raise
                        if read_only:
                            raise
                        record = store.require_session(record)
                    else:
                        final = store.finish(
                            record,
                            reason=None,
                            session_verified=session_verified,
                            article_verified=True,
                        )
                        return self._result(
                            provider=provider, action=KeeperAction.CHECKED
                        ).model_copy(update={"recovery": final.health})
                result = self._keep(
                    provider,
                    allow_credential_mint=allow_credential_mint
                    and record.session_required,
                    force_due=True,
                    _in_defense_scope=defense_scoped,
                    _dispatch_tracker=tracker,
                )
            if result.reason_code == "connection_interactive":
                if _renewal_proof_verified(result) and not session_verified:
                    _persist_session_verified(result.renewal_revision)
                unstarted = None if _did_dispatch() else before_claim
                return self._defer_interactive_recovery(
                    provider,
                    before_claim=unstarted,
                    interrupted_running=False,
                )
            if (
                result.action is KeeperAction.RENEWED
                and result.status is not SessionStatus.VERIFIED
            ):
                result = self._result(
                    provider=provider,
                    action=KeeperAction.RENEWAL_FAILED,
                    reason_code="session_verification_unresolved",
                    credential_attempt=result.credential_attempt,
                )
            observed_revision = result.renewal_revision or tracker.renewal_revision
            result = self._record(result)
            if result.reason_code == "connection_interactive":
                if (
                    _renewal_proof_verified(result)
                    or _revision_proof_verified(observed_revision)
                ) and not session_verified:
                    _persist_session_verified(observed_revision)
                return self._defer_interactive_recovery(
                    provider, interrupted_running=False
                )
            if not result.session_proof_verified:
                final = store.finish(
                    record,
                    reason=result.reason_code or result.action.value,
                    session_verified=session_verified,
                )
                return result.model_copy(update={"recovery": final.health})
            _persist_session_verified(observed_revision)
            pre_clear_refusal = _clear_pre_hold_if_present(observed_revision)
            if pre_clear_refusal == "connection_interactive" or (
                self._is_connection_interactive(provider)
            ):
                return self._defer_interactive_recovery(
                    provider, interrupted_running=False
                )
            if pre_clear_refusal is not None:
                final = store.finish(
                    record, reason="account_action", session_verified=True
                )
                return self._result(
                    provider=provider,
                    action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                    reason_code=pre_clear_refusal,
                    credential_attempt=result.credential_attempt,
                ).model_copy(update={"recovery": final.health})
            post_clear_blocked = self._connection_blocker_result(provider)
            if post_clear_blocked is not None:
                if post_clear_blocked.reason_code == "connection_interactive":
                    return self._defer_interactive_recovery(
                        provider, interrupted_running=False
                    )
                final = store.finish(
                    record, reason="account_action", session_verified=True
                )
                return self._result(
                    provider=provider,
                    action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                    reason_code=post_clear_blocked.reason_code,
                    credential_attempt=result.credential_attempt,
                ).model_copy(update={"recovery": final.health})
            blocker, _ = self._renewal_blocker(provider, distinguish_interactive=True)
            if blocker is not None:
                if blocker == "connection_interactive" or (
                    blocker == "account_action"
                    and self._is_connection_interactive(provider)
                ):
                    return self._defer_interactive_recovery(
                        provider, interrupted_running=False
                    )
                final = store.finish(record, reason=blocker, session_verified=True)
                return self._result(
                    provider=provider,
                    action=KeeperAction.CHECK_FAILED,
                    reason_code=blocker,
                    credential_attempt=result.credential_attempt,
                ).model_copy(update={"recovery": final.health})
            if self._is_connection_interactive(provider):
                return self._defer_interactive_recovery(
                    provider, interrupted_running=False
                )
            # Record authentication proof before content verification. A
            # malformed article cannot count as another failed login.
            marked = store.mark_article_dispatched(
                record,
                allow=_allow_article_dispatch,
                generation_id=self._sessions.recovery_generation(provider),
                session_verified=True,
                renewal_revision=(
                    record.verified_renewal_revision
                    if record.verified_renewal_revision is not None
                    else observed_revision
                ),
            )
            if marked is None:
                return _blocked_before_article_dispatch(allow_refund=False)
            record = marked
            article_dispatched_this_attempt = True
            reading_article = True
            self._sessions.verify_recovery_article(provider, str(record.url))
        except ProviderGuardBusyError:
            if not session_verified and _revision_proof_verified(
                tracker.renewal_revision
            ):
                _persist_session_verified(tracker.renewal_revision)
            until = self._utc_now() + _INTERACTIVE_RECOVERY_MIN_DEFER
            if before_claim is not None and not _did_dispatch():
                store.defer_before_dispatch(
                    provider,
                    previous=before_claim,
                    until=until,
                    reason="provider_guard_busy",
                )
            else:
                store.defer(
                    provider,
                    until=until,
                    reason="provider_guard_busy",
                    interrupted_running=False,
                )
            return self._result(
                provider=provider,
                action=KeeperAction.COOLDOWN,
                reason_code="provider_guard_busy",
            )
        except ProviderGuardPersistenceError as error:
            final = store.finish(
                record,
                reason=_failure_reason(error),
                session_verified=session_verified,
            )
            failure = self._result(
                provider=provider,
                action=KeeperAction.CHECK_FAILED
                if session_verified or read_only or not record.session_required
                else KeeperAction.RENEWAL_FAILED,
                credential_attempt=result.credential_attempt
                if result is not None
                else False,
                reason_code=final.health.reason,
            )
            if not session_verified:
                failure = self._record(failure)
            return failure.model_copy(update={"recovery": final.health})
        except PersistenceError:
            # Leave RUNNING for bounded reconciliation after a state-write
            # fault. Do not claim this dispatch is safe to replay.
            raise
        except Exception as error:
            if (
                isinstance(error, SessionRequiredError)
                and _reason_code(error) == "connection_interactive"
            ):
                unstarted = None if _did_dispatch() else before_claim
                return self._defer_interactive_recovery(
                    provider,
                    before_claim=unstarted,
                    interrupted_running=False,
                )
            final = store.finish(
                record,
                reason=(retryable_read_reason(error) if reading_article else None)
                or _failure_reason(error),
                session_verified=session_verified,
            )
            failure = self._result(
                provider=provider,
                action=KeeperAction.CHECK_FAILED
                if session_verified or read_only or not record.session_required
                else KeeperAction.RENEWAL_FAILED,
                credential_attempt=result.credential_attempt
                if result is not None
                else False,
                reason_code=final.health.reason,
            )
            if not session_verified:
                failure = self._record(failure)
            return failure.model_copy(update={"recovery": final.health})
        final = store.finish(
            record, reason=None, session_verified=True, article_verified=True
        )
        assert result is not None
        return result.model_copy(update={"recovery": final.health})

    def _keep(
        self,
        provider: str,
        *,
        allow_credential_mint: bool,
        ignore_escalation: bool = False,
        force_due: bool = False,
        _in_defense_scope: bool = False,
        _dispatch_tracker: _DispatchTracker | None = None,
    ) -> KeeperResult:
        # Only session-evidence holds permit bounded renewal: verification is
        # their remedy. Existing warm-reuse, readiness and credential-budget guards
        # still apply. Positive verification clears them through the evidence path;
        # failed attempts remain spent. Defense, operator, local-state and
        # incident-review holds still stop the keeper.
        hold = self._guard.peek(provider)
        if hold is not None:
            # Fail closed: only a hold that positively identifies itself as a
            # session-evidence class is renewable. An unreadable or unexpected
            # action blocks, so a future hold kind is never silently treated as
            # "the keeper may act on this".
            action = getattr(hold, "action", None)
            if action is GuardAction.INCIDENT_REVIEW_REQUIRED:
                blocked = self._connection_blocker_result(provider)
                if blocked is not None:
                    return blocked
                # R9: renewal stays blocked dead, but the hold permits the
                # one daily canary that could produce the contradicting
                # evidence a content incident can never otherwise get — a
                # held provider performs no provider I/O, so without this it
                # can never clear. The guard bounds the cadence; an hourly
                # cycle still yields one canary per day.
                return self._incident_review_canary(provider)
            if action not in SESSION_EVIDENCE_ACTIONS:
                return self._result(provider=provider, action=KeeperAction.HELD)

        # A provider with no session has nothing to renew, and every session
        # verb raises for it — which is why these never entered a cycle at all
        # and their transports rotted unwatched. Watch them instead.
        if not self._sessions.requires_session_for_provider(provider):
            return self._watch(provider)

        # A retrieval defense needs proof of article recovery, not a login.
        # The existing controller bounds this check and refuses it in cooldown.
        if self._sessions.defense_pending(provider):
            if (
                hold is None
                or getattr(hold, "action", None) not in SESSION_EVIDENCE_ACTIONS
            ):
                blocked = self._connection_blocker_result(provider)
                if blocked is not None:
                    return blocked
                return self._defense_canary(provider)
            # Check non-I/O blockers before consuming the defense probe gate so
            # blocked cycles never re-arm retrieval defense.
            blocked = self._defense_renewal_preflight_blocker(
                provider, ignore_escalation=ignore_escalation
            )
            if blocked is not None:
                return blocked
            # A previous read-only canary proved that authority needs renewal.
            # On a later eligible cycle, keep the ordinary warm-first remedy
            # (and its existing credential budget) under the same probe lock.
            # Reserving backoff spans BOTH warm and credential tiers.
            scope = (
                nullcontext()
                if _in_defense_scope
                else self._sessions.session_recovery_scope(provider)
            )
            try:
                with scope:
                    renewed = self._keep_session(
                        provider,
                        allow_credential_mint=allow_credential_mint,
                        ignore_escalation=ignore_escalation,
                        force_due=True,
                        _dispatch_tracker=_dispatch_tracker,
                    )
                    if renewed.action is KeeperAction.RENEWED:
                        if self._is_connection_interactive(provider):
                            return self._result(
                                provider=provider,
                                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                                status=SessionStatus.OPERATOR_ACTION,
                                stale=True,
                                credential_attempt=renewed.credential_attempt,
                                reason_code="connection_interactive",
                                renewal_revision=renewed.renewal_revision,
                            ).model_copy(
                                update={
                                    "session_proof_verified": (
                                        renewed.session_proof_verified
                                    )
                                }
                            )
                        proof = self._defense_canary(provider)
                        if proof.action is not KeeperAction.CHECKED:
                            return proof.model_copy(
                                update={
                                    "status": renewed.status,
                                    "credential_attempt": renewed.credential_attempt,
                                    "session_proof_verified": (
                                        renewed.session_proof_verified
                                    ),
                                    "renewal_revision": renewed.renewal_revision,
                                }
                            )
                    return renewed
            except ProviderDefenseError:
                return self._result(provider=provider, action=KeeperAction.COOLDOWN)
        return self._keep_session(
            provider,
            allow_credential_mint=allow_credential_mint,
            ignore_escalation=ignore_escalation,
            force_due=force_due,
            _dispatch_tracker=_dispatch_tracker,
        )

    def _defense_renewal_preflight_blocker(
        self, provider: str, *, ignore_escalation: bool
    ) -> KeeperResult | None:
        blocked = self._connection_blocker_result(provider)
        if blocked is not None:
            return blocked
        health = self._sessions.session_status(provider)
        if health.status is SessionStatus.OPERATOR_ACTION:
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                status=health.status,
                reason_code=_reason_code_value(health.failure_reason_code),
            )
        if health.status is SessionStatus.COOLDOWN and not self._cooldown_elapsed(
            health
        ):
            return self._result(
                provider=provider,
                action=KeeperAction.COOLDOWN,
                status=health.status,
                reason_code=_reason_code_value(health.failure_reason_code),
            )
        if not ignore_escalation:
            escalation = self._inconclusive_escalation(provider)
            if escalation is not None and self._escalation_canary_exhausted(provider):
                return escalation
        return None

    def _escalation_canary_exhausted(self, provider: str) -> bool:
        if self._outcomes is None:
            return True
        try:
            prior = self._outcomes.load(provider)
        except PersistenceError:
            raise
        except Exception:  # noqa: BLE001 - missing history fails closed
            return True
        if prior is None or not prior.keeper_observed:
            return True
        spent_at = prior.last_escalation_canary_at
        return (
            spent_at is not None
            and timedelta(0) <= self._utc_now() - spent_at < _WINDOW
        )

    def _keep_session(
        self,
        provider: str,
        *,
        allow_credential_mint: bool,
        ignore_escalation: bool,
        force_due: bool,
        _dispatch_tracker: _DispatchTracker | None = None,
    ) -> KeeperResult:
        blocked = self._connection_blocker_result(provider)
        if blocked is not None:
            return blocked
        health = self._sessions.session_status(provider)
        status = health.status
        if status is SessionStatus.OPERATOR_ACTION:
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                status=status,
                reason_code=_reason_code_value(health.failure_reason_code),
            )
        if status is SessionStatus.COOLDOWN and not self._cooldown_elapsed(health):
            return self._result(
                provider=provider,
                action=KeeperAction.COOLDOWN,
                status=status,
                reason_code=_reason_code_value(health.failure_reason_code),
            )

        stale = self._is_stale(health)
        if not stale and not force_due:
            return self._result(
                provider=provider,
                action=KeeperAction.FRESH,
                status=status,
            )
        if not ignore_escalation:
            escalation = self._inconclusive_escalation(provider)
            if escalation is not None and not self._escalation_canary_clears(provider):
                return escalation
            # A FULL canary supplies contradicting entitlement evidence, admitting
            # one renewal. Success resets the streak; failure re-latches it with the
            # canary budget spent for the day.
        return self._renew(
            provider,
            status=status,
            allow_credential_mint=allow_credential_mint,
            _dispatch_tracker=_dispatch_tracker,
        )

    def _connection_blocker_result(self, provider: str) -> KeeperResult | None:
        blocker_fn = getattr(self._sessions, "maintenance_blocker", None)
        if blocker_fn is not None:
            reason = blocker_fn(provider)
            if reason in _CONNECTION_BLOCKERS:
                return self._result(
                    provider=provider,
                    action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                    status=SessionStatus.OPERATOR_ACTION,
                    reason_code=reason,
                )
            return None
        requires_fn = getattr(self._sessions, "requires_session_for_provider", None)
        if requires_fn is None or not requires_fn(provider):
            return None
        health = self._sessions.session_status(provider)
        reason = _reason_code_value(health.failure_reason_code)
        if (
            health.status is SessionStatus.OPERATOR_ACTION
            and reason in _CONNECTION_BLOCKERS
        ):
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                status=SessionStatus.OPERATOR_ACTION,
                reason_code=reason,
            )
        return None

    def _defense_canary(self, provider: str) -> KeeperResult:
        result = self._guard.run_incident_review_canary(
            provider, lambda: self._sessions.provider_check(provider)
        )
        action = (
            KeeperAction.CHECKED
            if result.action is GuardAction.HEALTHY
            else KeeperAction.COOLDOWN
            if result.action is GuardAction.TRANSIENT_FAILURE
            else KeeperAction.BUSY
            if result.action is GuardAction.CHECK_IN_PROGRESS
            else KeeperAction.HELD
        )
        return self._result(
            provider=provider, action=action, reason_code=result.action.value
        )

    def _incident_review_canary(self, provider: str) -> KeeperResult:
        """Run the guard's bounded canary under an incident-review hold (R9).

        A FULL result clears the hold through the guard's evidence path —
        the same principle as session-evidence holds clearing on verified
        renewal, not an acknowledgement. Anything else leaves the hold for
        review exactly as before.
        """

        result = self._guard.run_incident_review_canary(
            provider,
            lambda: self._sessions.provider_check(provider),
        )
        if result.action is GuardAction.HEALTHY:
            return self._result(
                provider=provider,
                action=KeeperAction.CHECKED,
                reason_code="incident_hold_cleared",
            )
        # Carry the guard's verdict: a suppressed canary, a contended store,
        # and a local-state fault must stay distinguishable in the outcome
        # record, or a persistence fault reads as normal bounded cadence.
        return self._result(
            provider=provider,
            action=KeeperAction.HELD,
            reason_code=result.action.value,
        )

    def _drip_one_candidate(self, provider: str) -> None:
        """Measure at most one candidate fingerprint this cycle (R8).

        Advisory work beside the watch, never its verdict: the drip heals the
        fast path, while the watch reports whether the provider is serving.
        A drip failure therefore changes no keeper action — it is swallowed
        so a pin-store fault cannot turn a healthy watch into an alert.
        """

        if self._transport_pins is None:
            return
        # Broad by design: this is advisory background work riding a
        # scheduled cycle whose real job is session upkeep, and a keeper
        # cycle must not die because a pin file was strange. A wiring
        # mistake cannot hide behind it, though — composition's conformance
        # test pins the injected object against the protocol, and a drip
        # that never progresses leaves a standing rot signal visible in
        # `newsclip health`.
        with suppress(Exception):
            self._transport_pins.drip(provider)

    def _watch(self, provider: str) -> KeeperResult:
        """Watch transport drift for a sessionless provider.

        Run one bounded provider check inside the existing cycle, respecting
        defense before any request. When uncontained and a rot signal remains,
        measure at most one candidate fingerprint per hour. Stop measuring once
        a pin is healthy or the candidate pool is exhausted."""

        result = self._sessions.provider_check(provider)
        if result.ok:
            # Drip after the check, never before: the defense gate lives
            # inside `provider_check`, and probing ahead of it would feed a
            # contained edge for a whole cooldown — the one thing this
            # watch has always promised not to do.
            self._drip_one_candidate(provider)
            return self._result(provider=provider, action=KeeperAction.CHECKED)
        if result.failure is ProviderCheckFailure.PROVIDER_DEFENSE:
            # Containment is the system waiting exactly as designed, and the
            # check declined to contact the provider at all. Paging for it
            # would train the reader to ignore the alerts that do matter —
            # the same reason a session cooldown is not an attention action.
            return self._result(
                provider=provider,
                action=KeeperAction.COOLDOWN,
                reason_code=result.failure.value,
            )
        # A failed check that is not containment is exactly when a rotted
        # fingerprint shows: the provider stopped serving and no cooldown is
        # armed. Measure one candidate so the drip can heal it.
        self._drip_one_candidate(provider)
        return self._result(
            provider=provider,
            action=KeeperAction.CHECK_FAILED,
            reason_code=result.failure.value if result.failure is not None else None,
        )

    def _reserve_credential_budget(
        self,
        provider: str,
        *,
        limit: int,
        allow: Callable[[], bool],
    ) -> bool:
        try:
            return self._budget.reserve(provider, limit=limit, allow=allow)
        except TypeError as error:
            if "allow" not in str(error):
                raise
            if not allow():
                return False
            return self._budget.reserve(provider, limit=limit)

    def _renew(
        self,
        provider: str,
        *,
        status: SessionStatus,
        allow_credential_mint: bool,
        _dispatch_tracker: _DispatchTracker | None = None,
    ) -> KeeperResult:
        # Warm first, without permission to spend anything. Only a warm
        # attempt that reports it needed credentials can justify claiming one,
        # so the budget counts submissions rather than intentions and needs no
        # way to hand an unused claim back.
        warm = self._attempt(
            provider,
            status=status,
            credential_attempt=False,
            _dispatch_tracker=_dispatch_tracker,
        )
        if warm.reason_code != _CREDENTIAL_MINT_NOT_PERMITTED:
            return warm

        # Being unable to submit credentials and having already spent the day's
        # attempt are different things. The first needs a person; the second is
        # the window waiting to roll, and paging for it every cycle until then
        # is indistinguishable from a real account lockout.
        if not allow_credential_mint or self._policy.credential_attempts_per_day <= 0:
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                status=status,
                stale=True,
                reason_code=_CREDENTIAL_MINT_NOT_PERMITTED,
                renewal_revision=warm.renewal_revision,
            )
        if not self._credentials_usable(provider):
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                status=status,
                stale=True,
                reason_code=_CREDENTIAL_HOST_NOT_READY,
                renewal_revision=warm.renewal_revision,
            )
        # Recheck maintenance gates right before and under the budget lock:
        # sign-in or disconnect opened during warm rehydration, readiness
        # checks, or lock contention must not consume a mint attempt with
        # zero mint calls.
        blocked = self._connection_blocker_result(provider)
        if blocked is not None:
            return blocked.model_copy(
                update={"stale": True, "renewal_revision": warm.renewal_revision}
            )
        blocked_under_lock: list[KeeperResult] = []

        def _allow_credential_reserve() -> bool:
            current_blocker = self._connection_blocker_result(provider)
            if current_blocker is not None:
                blocked_under_lock.append(current_blocker)
                return False
            return True

        reserved = self._reserve_credential_budget(
            provider,
            limit=self._policy.credential_attempts_per_day,
            allow=_allow_credential_reserve,
        )
        if blocked_under_lock:
            return blocked_under_lock[-1].model_copy(
                update={"stale": True, "renewal_revision": warm.renewal_revision}
            )
        if not reserved:
            return self._result(
                provider=provider,
                action=KeeperAction.COOLDOWN,
                status=status,
                stale=True,
                reason_code=_CREDENTIAL_BUDGET_SPENT,
            )
        # Claimed before dispatch: a crash after this point must still consume
        # the attempt, because credentials may already have been submitted.
        return self._attempt(
            provider,
            status=status,
            credential_attempt=True,
            _dispatch_tracker=_dispatch_tracker,
        )

    def _attempt(
        self,
        provider: str,
        *,
        status: SessionStatus,
        credential_attempt: bool,
        _dispatch_tracker: _DispatchTracker | None = None,
    ) -> KeeperResult:
        from .renewal_observation import observe_renewal

        with observe_renewal(
            provider,
            self._outcomes.issue_observation if self._outcomes else None,
        ) as observation:
            try:
                result = self._attempt_observed(
                    provider,
                    status=status,
                    credential_attempt=credential_attempt,
                    _dispatch_tracker=_dispatch_tracker,
                )
            finally:
                if _dispatch_tracker is not None and (
                    observation.entered or observation.revision is not None
                ):
                    _dispatch_tracker.login_dispatched = True
                    if observation.revision is not None:
                        _dispatch_tracker.renewal_revision = observation.revision
            if result is None:
                if _dispatch_tracker is not None:
                    _dispatch_tracker.login_dispatched = True
                result = self._renewed(provider, credential_attempt=credential_attempt)
            elif result.reason_code == "connection_interactive":
                entered = (
                    observation.entered
                    or observation.revision is not None
                    or credential_attempt
                )
                if not entered:
                    return result
                if _dispatch_tracker is not None:
                    _dispatch_tracker.login_dispatched = True
            else:
                if _dispatch_tracker is not None:
                    _dispatch_tracker.login_dispatched = True
            if observation.issue is not None:
                # Local failures before any authority observation still have
                # an ordered outcome. Real verification stamps inside its lock.
                if observation.revision is None:
                    observation.stamp()
                result = result.model_copy(
                    update={"renewal_revision": observation.revision}
                )
                if _dispatch_tracker is not None and observation.revision is not None:
                    _dispatch_tracker.renewal_revision = observation.revision
            return result

    def _attempt_observed(
        self,
        provider: str,
        *,
        status: SessionStatus,
        credential_attempt: bool,
        _dispatch_tracker: _DispatchTracker | None = None,
    ) -> KeeperResult | None:
        """Run one acquisition, returning its failure or None on success.

        A failure re-reads session state rather than echoing what was read
        before the attempt: acquisition can move a session on as it fails —
        to a cooldown, for instance — and reporting the earlier value would
        describe a state the provider is no longer in.
        """

        try:
            self._sessions.login(
                provider,
                headless=True,
                allow_credential_mint=credential_attempt,
                challenge_mode=self._challenge_mode,
            )
        except OperatorActionRequiredError as error:
            # A terminal account or login verdict, never retried here.
            return self._result(
                provider=provider,
                action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                status=self._settled_status(provider, status),
                stale=True,
                credential_attempt=credential_attempt,
                reason_code=_reason_code_value(error.reason_code),
            )
        except PersistenceError:
            raise
        except Exception as error:
            # Local infrastructure often clears itself, but upkeep that fails
            # every cycle still ends in a dead session, so it is reported
            # rather than left silent.
            return self._result(
                provider=provider,
                action=KeeperAction.RENEWAL_FAILED,
                status=self._settled_status(provider, status),
                stale=True,
                credential_attempt=credential_attempt,
                reason_code=_failure_reason(error),
                incident_id=getattr(error, "incident_id", None),
            )
        return None

    def _settled_status(
        self,
        provider: str,
        fallback: SessionStatus,
    ) -> SessionStatus:
        """Read where the session ended up, falling back to where it began."""

        try:
            return self._sessions.session_status(provider).status
        except PersistenceError:
            raise
        except Exception:
            return fallback

    def _renewed(self, provider: str, *, credential_attempt: bool) -> KeeperResult:
        health = self._sessions.session_status(provider)
        status = health.status
        if status is not SessionStatus.VERIFIED:
            if (
                status is SessionStatus.OPERATOR_ACTION
                and _reason_code_value(health.failure_reason_code)
                == "connection_interactive"
            ) or self._is_connection_interactive(provider, health):
                return self._result(
                    provider=provider,
                    action=KeeperAction.OPERATOR_ACTION_REQUIRED,
                    status=SessionStatus.OPERATOR_ACTION,
                    stale=True,
                    credential_attempt=credential_attempt,
                    reason_code="connection_interactive",
                )
            blocked = self._connection_blocker_result(provider)
            if blocked is not None:
                return blocked.model_copy(
                    update={
                        "stale": True,
                        "credential_attempt": credential_attempt,
                    }
                )
            return self._result(
                provider=provider,
                action=KeeperAction.RENEWAL_FAILED,
                status=status,
                stale=True,
                credential_attempt=credential_attempt,
                reason_code=_VERIFICATION_UNRESOLVED,
            )
        self._record_lifetime(provider)
        return self._result(
            provider=provider,
            action=KeeperAction.RENEWED,
            status=status,
            stale=True,
            credential_attempt=credential_attempt,
        ).model_copy(update={"session_proof_verified": True})

    def _record_lifetime(self, provider: str) -> None:
        """Store how long the publisher actually issued this session for."""

        if self._session_lifetimes is None:
            return
        try:
            seconds = self._sessions.session_lifetime_seconds(provider)
            if seconds is not None:
                self._session_lifetimes.record(provider, seconds)
        except Exception:
            return

    def _credentials_usable(self, provider: str) -> bool:
        """Report whether this host could complete the login at all.

        Readiness is the honest gate: a provider whose login can present a
        visual challenge reports its solver as a missing requirement when the
        host lacks it, so the keeper escalates instead of burning an attempt
        it cannot finish. Whether the day still has room is asked separately,
        because that answer is a wait rather than a person's problem.
        """

        readiness = self._readiness_probe(provider)
        return readiness is not None and not readiness.missing

    def _inconclusive_escalation(self, provider: str) -> KeeperResult | None:
        """Stop an unresolved probe streak without diagnosing the account.

        Preserve the existing bounded daily canary and operator-reviewed exit.
        Neither repetition nor a failed canary proves entitlement is missing.
        Historical counters remain diagnostic history, not account evidence.
        """

        if self._outcomes is None:
            return None
        try:
            prior = self._outcomes.load(provider)
        except PersistenceError:
            raise
        except Exception:  # noqa: BLE001 - a missing history is not an error
            return None
        if prior is None:
            return None
        # Track unresolved entitlement independently of the latest failure type;
        # alternating transport failures must not hide the accumulated streak.
        streak = getattr(prior, "consecutive_inconclusive", 0)
        if streak < _INCONCLUSIVE_STREAK:
            return None
        return self._result(
            provider=provider,
            action=KeeperAction.OPERATOR_ACTION_REQUIRED,
            stale=True,
            reason_code=_VERIFICATION_UNRESOLVED,
        )

    def _escalation_canary_clears(self, provider: str) -> bool:
        """Allow one renewal only when bounded evidence contradicts the latch.

        Spend at most one guarded canary per provider per 24h before dispatch so
        interruption cannot refund its budget. Only FULL content with an identity
        match admits renewal. Containment, failure or spent budget preserves the
        latch; provider_check enforces defense before any provider request."""

        if self._outcomes is None:
            return False
        if not self._outcomes.spend_escalation_canary(provider):
            return False
        try:
            check = self._sessions.provider_check(provider)
        except PersistenceError:
            raise
        except Exception:  # noqa: BLE001 - no evidence keeps the latch
            return False
        return check.ok

    def _cooldown_elapsed(self, health: SessionHealth) -> bool:
        retry_not_before = health.retry_not_before
        return retry_not_before is None or retry_not_before <= self._utc_now()

    def _is_stale(self, health: SessionHealth) -> bool:
        if health.status is not SessionStatus.VERIFIED:
            return True
        verified_at = health.last_verified_at
        if verified_at is None:
            return True
        age = self._utc_now() - verified_at
        return age >= timedelta(hours=self._policy.max_age_hours)


__all__ = [
    "CredentialBudget",
    "KeeperAction",
    "KeeperNextAction",
    "KeeperOverallState",
    "KeeperPolicy",
    "KeeperResult",
    "SessionKeeper",
]
