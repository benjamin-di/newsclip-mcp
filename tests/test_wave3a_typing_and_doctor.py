"""Wave 3A behavioral contracts: inert doctor helper, compose pin, ops hygiene."""

from __future__ import annotations

import subprocess
import tomllib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from newsclip.composition import build_registry
from newsclip.doctor import build_doctor_report
from newsclip.models import ProviderCapabilities, ProviderReadiness
from newsclip.providers.builtins import BUILTIN_PROVIDER_REGISTRATIONS

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_build_doctor_report_is_pure_and_runs_zero_credential_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("inert doctor helper must not invoke probes or subprocess")

    monkeypatch.setattr(subprocess, "run", _forbid)
    for key, registration in BUILTIN_PROVIDER_REGISTRATIONS.items():
        if registration.check_credential_readiness is not None:
            monkeypatch.setitem(
                BUILTIN_PROVIDER_REGISTRATIONS,
                key,
                replace(registration, check_credential_readiness=_forbid),
            )

    registry = build_registry()
    report = build_doctor_report(
        registry,
        browser_engine_available=True,
        virtual_display_active=False,
        host_xvfb_available=True,
        docker_fallback_available=False,
    )

    assert report.providers == tuple(provider.key for provider in registry)
    assert "ft" in report.browser_providers
    assert "wsj" in report.browser_providers
    assert "cnbc" not in report.browser_providers
    assert "guardian" not in report.browser_providers
    assert report.provider_readiness == ()
    assert report.browser_engine_available is True
    assert report.virtual_display_active is False
    assert report.host_xvfb_available is True
    assert report.docker_fallback_available is False
    assert report.browser_ready is True

    public = report.public_dict()
    assert public["browser_ready"] is True
    assert public["provider_readiness"] == []
    assert public["providers"] == list(report.providers)
    assert public["browser_providers"] == list(report.browser_providers)


def test_build_doctor_report_handles_custom_and_explicit_readiness() -> None:
    custom_http = SimpleNamespace(
        key="fixture_http",
        login_recipe=None,
        capabilities=ProviderCapabilities(
            retrieval_transport="http",
            search_transport="http",
        ),
    )
    custom_browser = SimpleNamespace(
        key="fixture_browser",
        login_recipe=None,
        capabilities=ProviderCapabilities(
            retrieval_transport="browser",
            search_transport="http",
        ),
    )
    readiness = (ProviderReadiness(provider="fixture_http", missing=()),)

    report = build_doctor_report(
        (custom_http, custom_browser),  # type: ignore[arg-type]
        browser_engine_available=False,
        virtual_display_active=False,
        host_xvfb_available=False,
        docker_fallback_available=False,
        provider_readiness=readiness,
    )

    assert report.providers == ("fixture_http", "fixture_browser")
    assert report.browser_providers == ("fixture_browser",)
    assert report.provider_readiness == readiness
    assert report.browser_ready is False


def test_compose_requires_newsclip_version_without_stale_fallback() -> None:
    text = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")

    assert "0.7.0" not in text
    assert (
        "image: ghcr.io/benjamin-di/newsclip-mcp:"
        "${NEWSCLIP_VERSION:?NEWSCLIP_VERSION must be set}" in text
    )
    assert (
        "image: ghcr.io/benjamin-di/newsclip-login-browser:"
        "${NEWSCLIP_VERSION:?NEWSCLIP_VERSION must be set}" in text
    )


def test_ops_server_removes_stale_op_token_env_constant() -> None:
    import newsclip.ops_server as ops_server

    assert not hasattr(ops_server, "_OP_TOKEN_ENV")
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in (ops_server.__doc__ or "")
    assert "service-account token" not in (ops_server.__doc__ or "")


def test_pyproject_enforces_wave3a_mypy_gates() -> None:
    config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    mypy_cfg = config["tool"]["mypy"]
    assert mypy_cfg.get("check_untyped_defs") is True

    strict_modules: set[str] = set()
    for override in mypy_cfg.get("overrides", ()):
        if override.get("disallow_untyped_defs") is True:
            mod = override.get("module")
            if isinstance(mod, str):
                strict_modules.add(mod)
            elif isinstance(mod, list):
                strict_modules.update(mod)

    expected = {
        "newsclip.tenancy",
        "newsclip.connection_controls",
        "newsclip.subscription_access",
        "newsclip.subscription_routing",
        "newsclip.connections",
        "newsclip.standalone",
        "newsclip.archive",
    }
    assert expected <= strict_modules
