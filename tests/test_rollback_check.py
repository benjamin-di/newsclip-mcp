from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "rollback-check.py"


def _load_rollback_check():
    spec = importlib.util.spec_from_file_location("rollback_check_script", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_normalize_version() -> None:
    mod = _load_rollback_check()
    assert mod.normalize_version("2.6.11") == "2.6.11"
    assert mod.normalize_version("v2.6.11") == "2.6.11"
    assert mod.normalize_version("  v0.10.0  ") == "0.10.0"
    with pytest.raises(ValueError, match="invalid release version"):
        mod.normalize_version("2.6")
    with pytest.raises(ValueError, match="invalid release version"):
        mod.normalize_version("not-a-version")


def test_signin_window_version_helpers() -> None:
    mod = _load_rollback_check()
    assert mod.parse_semver("0.8.4") == (0, 8, 4)
    assert mod.parse_semver("1.1.0rc1") == (1, 1, 0)
    with pytest.raises(ValueError, match="invalid semver"):
        mod.parse_semver("abc")

    assert mod.expected_browser_store_tables("0.8.4") == {"sessions"}
    assert mod.expected_browser_store_tables("0.9.9") == {"sessions"}
    assert mod.expected_browser_store_tables("0.10.0") == {
        "sessions",
        "revocations",
        "session_families",
    }
    assert mod.expected_browser_store_tables("1.1.0") == {
        "sessions",
        "revocations",
        "session_families",
    }

    assert mod.is_compatible_current_signin_window("0.10.0") is False
    assert mod.is_compatible_current_signin_window("1.0.9") is False
    assert mod.is_compatible_current_signin_window("1.1.0") is True
    assert mod.is_compatible_current_signin_window("1.9.5") is True
    assert mod.is_compatible_current_signin_window("2.0.0") is False


def test_resolve_previous_version_precedence() -> None:
    mod = _load_rollback_check()
    compat = {
        "schema": 1,
        "version": "2.6.12",
        "state": {"change": "compatible", "rollback_versions": ["2.6.10", "2.6.11"]},
    }
    assert (
        mod.resolve_previous_version(
            compat,
            cli_previous="v2.6.9",
            env_previous="2.6.8",
            git_runner=lambda *_: pytest.fail("should not invoke git"),
        )
        == "2.6.9"
    )
    assert (
        mod.resolve_previous_version(
            compat,
            env_previous="v2.6.8",
            git_runner=lambda *_: pytest.fail("should not invoke git"),
        )
        == "2.6.8"
    )
    assert (
        mod.resolve_previous_version(
            compat,
            git_runner=lambda *_: pytest.fail("should not invoke git"),
        )
        == "2.6.11"
    )
    unordered_compat = {
        "schema": 1,
        "version": "2.6.13",
        "state": {"change": "compatible", "rollback_versions": ["2.6.12", "2.6.11"]},
    }
    assert (
        mod.resolve_previous_version(
            unordered_compat,
            git_runner=lambda *_: pytest.fail("should not invoke git"),
        )
        == "2.6.12"
    )


def test_resolve_previous_version_when_rollback_versions_omitted() -> None:
    mod = _load_rollback_check()
    compat = {
        "schema": 1,
        "version": "2.6.12",
        "state": {"change": "none", "from": "v2", "to": "v2"},
    }
    tag_shas = {
        "v2.6.12^{commit}": "a" * 40,
        "v2.6.11^{commit}": "b" * 40,
        "v2.6.10^{commit}": "c" * 40,
    }

    def fake_git(*args: str) -> str:
        if args[:2] == ("tag", "--merged"):
            return "v2.6.10\nv2.6.12\nv-ignored\nv2.6.11\n"
        if args[0] == "rev-parse":
            return tag_shas[args[1]]
        raise AssertionError(f"unexpected git args: {args}")

    # HEAD on v2.6.12 tag -> pick immediately preceding tag v2.6.11.
    assert (
        mod.resolve_previous_version(
            compat,
            head_sha="a" * 40,
            git_runner=fake_git,
        )
        == "2.6.11"
    )

    # HEAD ahead of v2.6.12 tag -> pick declared version 2.6.12.
    assert (
        mod.resolve_previous_version(
            compat,
            head_sha="f" * 40,
            git_runner=fake_git,
        )
        == "2.6.12"
    )


def test_resolve_previous_version_errors_when_no_prior_tag() -> None:
    mod = _load_rollback_check()
    compat = {
        "schema": 1,
        "version": "1.0.0",
        "state": {"change": "none", "from": None, "to": None},
    }

    with pytest.raises(RuntimeError, match="no reachable release tag"):
        mod.resolve_previous_version(
            compat,
            head_sha="a" * 40,
            git_runner=lambda *_: "",
        )

    def only_current_tag(*args: str) -> str:
        if args[:2] == ("tag", "--merged"):
            return "v1.0.0\n"
        if args == ("rev-parse", "v1.0.0^{commit}"):
            return "a" * 40
        raise AssertionError(f"unexpected git args: {args}")

    with pytest.raises(RuntimeError, match="no previous release tag"):
        mod.resolve_previous_version(
            compat,
            head_sha="a" * 40,
            git_runner=only_current_tag,
        )
