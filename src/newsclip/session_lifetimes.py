"""Record how long a freshly verified session's cookies were issued for.

The renewal policy renews on a fixed age, but the publisher decides the real
lifetime. Keeping the observed lifetime per provider turns "12 hours felt
about right" into a measured distribution, without reading an article or
undoing the renewal cadence. Observability only: nothing here decides a
renewal, arms defense or makes a request.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field, ValidationError

from .errors import PersistenceError
from .models import FrozenModel
from .private_state import PrivateStateError, atomic_private_write, exclusive_lock
from .provider_keys import PROVIDER_KEY_PATTERN, is_provider_key

#: Long enough to see a weekly rhythm, short enough to stay small.
RETENTION = timedelta(days=30)
_MAX_EVENTS = 200
_MAX_STATE_BYTES = 96 * 1024
_LOCK_TIMEOUT_SECONDS = 5.0


class SessionLifetimeError(PersistenceError):
    """The lifetime log could not be read or committed safely."""


class SessionLifetimeEvent(FrozenModel):
    at: AwareDatetime
    #: Seconds until the *earliest* session cookie expires at verification.
    seconds: float = Field(ge=0)


class SessionLifetimeLog(FrozenModel):
    schema_version: Literal[1] = 1
    provider: str = Field(pattern=PROVIDER_KEY_PATTERN)
    events: tuple[SessionLifetimeEvent, ...] = Field(default=(), max_length=_MAX_EVENTS)


class SessionLifetimeSummary(FrozenModel):
    """What health shows: the shortest, longest and latest issued lifetime."""

    shortest_seconds: float = Field(ge=0)
    longest_seconds: float = Field(ge=0)
    latest_seconds: float = Field(ge=0)
    latest_at: AwareDatetime
    samples: int = Field(ge=0)


class SessionLifetimeStore:
    """Process-safe per-provider log under ``state/session-lifetimes``."""

    def __init__(
        self,
        root: Path,
        *,
        utc_now: Callable[[], datetime] | None = None,
        lock_timeout_seconds: float = _LOCK_TIMEOUT_SECONDS,
    ) -> None:
        self.root = Path(root)
        self._utc_now = utc_now or (lambda: datetime.now(UTC))
        self._lock_timeout_seconds = lock_timeout_seconds

    def record(self, provider: str, seconds: float) -> None:
        """Append one observed lifetime. Unreadable prior state is replaced."""

        path = self._path(provider)
        now = self._utc_now()
        try:
            with exclusive_lock(
                path.with_suffix(".lock"),
                timeout_seconds=self._lock_timeout_seconds,
            ):
                try:
                    prior = self._load(provider)
                except SessionLifetimeError:
                    prior = None
                kept = [
                    event
                    for event in (prior.events if prior is not None else ())
                    if now - RETENTION <= event.at <= now
                ]
                kept.append(SessionLifetimeEvent(at=now, seconds=max(0.0, seconds)))
                log = SessionLifetimeLog(
                    provider=provider, events=tuple(kept[-_MAX_EVENTS:])
                )
                payload = (
                    json.dumps(
                        log.model_dump(mode="json"),
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    + "\n"
                ).encode()
                atomic_private_write(path, payload)
        except PrivateStateError as error:
            raise SessionLifetimeError("session lifetime log write failed") from error

    def summary(self, provider: str) -> SessionLifetimeSummary | None:
        """The retained window's range, or None when nothing was observed."""

        log = self._load(provider)
        if log is None:
            return None
        now = self._utc_now()
        recent = [event for event in log.events if now - RETENTION <= event.at <= now]
        if not recent:
            return None
        latest = max(recent, key=lambda event: event.at)
        return SessionLifetimeSummary(
            shortest_seconds=min(event.seconds for event in recent),
            longest_seconds=max(event.seconds for event in recent),
            latest_seconds=latest.seconds,
            latest_at=latest.at,
            samples=len(recent),
        )

    def _load(self, provider: str) -> SessionLifetimeLog | None:
        path = self._path(provider)
        if path.is_symlink():
            raise SessionLifetimeError("session lifetime log is invalid")
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise SessionLifetimeError("session lifetime log is unreadable") from error
        if len(raw) > _MAX_STATE_BYTES:
            raise SessionLifetimeError("session lifetime log is oversized")
        try:
            log = SessionLifetimeLog.model_validate_json(raw)
        except ValidationError as error:
            raise SessionLifetimeError("session lifetime log is invalid") from error
        if log.provider != provider:
            raise SessionLifetimeError("session lifetime log is inconsistent")
        return log

    def _path(self, provider: str) -> Path:
        if not is_provider_key(provider):
            raise SessionLifetimeError("session lifetime provider key is invalid")
        return self.root / f"{provider}.json"


__all__ = [
    "RETENTION",
    "SessionLifetimeError",
    "SessionLifetimeEvent",
    "SessionLifetimeLog",
    "SessionLifetimeStore",
    "SessionLifetimeSummary",
]
