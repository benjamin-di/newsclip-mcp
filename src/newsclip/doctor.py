"""Pure, inert doctor report construction shared by CLI and standalone API."""

from __future__ import annotations

from collections.abc import Iterable

from .models import DoctorReport, ProviderReadiness
from .providers.base import Provider
from .providers.builtins import BUILTIN_PROVIDER_REGISTRATIONS


def _requires_browser(provider: Provider) -> bool:
    if (
        provider.login_recipe is not None
        or provider.capabilities.retrieval_transport == "browser"
        or provider.capabilities.search_transport == "browser"
    ):
        return True
    registration = BUILTIN_PROVIDER_REGISTRATIONS.get(provider.key)
    return registration is not None and bool(registration.approved_challenge_vendors)


def build_doctor_report(
    registry: Iterable[Provider],
    *,
    browser_engine_available: bool,
    virtual_display_active: bool,
    host_xvfb_available: bool,
    docker_fallback_available: bool = False,
    provider_readiness: Iterable[ProviderReadiness] = (),
) -> DoctorReport:
    """Assemble a ``DoctorReport`` strictly from in-memory inputs.

    Performs zero credential probes, zero network calls, and zero 1Password or
    vault calls. Callers that want provider-scoped readiness data pass it in
    explicitly via ``provider_readiness``.
    """

    registered = tuple(registry)
    return DoctorReport(
        providers=tuple(provider.key for provider in registered),
        browser_providers=tuple(
            provider.key for provider in registered if _requires_browser(provider)
        ),
        provider_readiness=tuple(provider_readiness),
        browser_engine_available=browser_engine_available,
        virtual_display_active=virtual_display_active,
        host_xvfb_available=host_xvfb_available,
        docker_fallback_available=docker_fallback_available,
    )
