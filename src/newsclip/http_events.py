"""Closed, redacted HTTP-attempt telemetry schemas shared without browser runtime."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Protocol

from pydantic import Field, model_validator

from .errors import TransportFailure
from .models import FrozenModel


class HttpOperationRole(StrEnum):
    SEARCH = "search"
    FETCH = "fetch"
    VERIFICATION = "verification"
    OTHER = "other"


class HttpRouteMode(StrEnum):
    SHARED_AFFINITY = "shared_affinity"
    OVERFLOW_EPHEMERAL = "overflow_ephemeral"
    AUTHENTICATED_AFFINITY = "authenticated_affinity"


class HttpRetryReason(StrEnum):
    NONE = "none"
    TRANSPORT = "transport"
    STATUS = "status"
    PROVIDER_RESPONSE = "provider_response"


class HttpAttemptOutcome(StrEnum):
    RESPONSE = "response"
    TRANSPORT_ERROR = "transport_error"


class HttpAttemptEvent(FrozenModel):
    event: Literal["http_attempt"] = "http_attempt"
    provider: str = Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")
    role: HttpOperationRole
    policy_attempt: int = Field(ge=1, le=2)
    retry_reason: HttpRetryReason
    impersonate: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    route_mode: HttpRouteMode
    contention: bool
    outcome: HttpAttemptOutcome
    status: int | None = Field(default=None, ge=100, le=599)
    transport_failure: TransportFailure | None = None
    duration_ms: float = Field(ge=0, allow_inf_nan=False)
    datadome_header_present: bool = False
    datadome_cookie_present: bool = False
    route_request_index: int | None = Field(default=None, ge=1)
    route_id: str | None = Field(default=None, pattern=r"^http-route-[0-9a-f]{16}$")
    session_generation_fingerprint: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{12}$"
    )
    # Whole-jar comparisons, not a claim about the Cookie header for this URL.
    request_cookies_changed: bool | None = None
    response_cookies_changed: bool | None = None
    redirected: bool | None = None

    @model_validator(mode="after")
    def validate_outcome(self) -> HttpAttemptEvent:
        response = self.outcome is HttpAttemptOutcome.RESPONSE
        if response != (self.status is not None):
            raise ValueError("HTTP response outcome/status is inconsistent")
        if response == (self.transport_failure is not None):
            raise ValueError("HTTP transport outcome/category is inconsistent")
        return self


class HttpAttemptTrace(Protocol):
    """Minimal trace sink surface needed by the HTTP transport client."""

    def try_write(
        self,
        event: HttpAttemptEvent,
        *,
        provider: str | None = None,
    ) -> bool: ...

    def note_diagnostic_loss(
        self,
        category: Literal[
            "event_write",
            "screenshot_capture",
            "screenshot_write",
        ],
        *,
        provider: str | None = None,
    ) -> None: ...

    def flush_health(self) -> bool: ...


__all__ = [
    "HttpAttemptEvent",
    "HttpAttemptOutcome",
    "HttpAttemptTrace",
    "HttpOperationRole",
    "HttpRetryReason",
    "HttpRouteMode",
]
