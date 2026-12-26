"""Tests for ConnectionControls read-only status and locked legacy marker adoption."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from newsclip.connection_controls import ConnectionControls


def test_status_on_already_marked_record_performs_no_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    controls = ConnectionControls(tmp_path, clock=lambda: 1_000.0)
    controls.initialize("ft", "default")
    assert controls.marker(controls.path("ft", "default")).exists()

    def forbid_write(*args, **kwargs):
        raise AssertionError("status must not write when marker already exists")

    def forbid_lock(*args, **kwargs):
        raise AssertionError("status must not acquire lock when marker already exists")

    def forbid_mark(*args, **kwargs):
        raise AssertionError("status must not call mark when marker already exists")

    monkeypatch.setattr(
        "newsclip.connection_controls.atomic_private_write", forbid_write
    )
    monkeypatch.setattr("newsclip.connection_controls.exclusive_lock", forbid_lock)
    monkeypatch.setattr(controls, "mark", forbid_mark)

    value = controls.status("ft", "default")
    assert value["phase"] == 0


def test_legacy_unadopted_record_adopts_marker_under_lock_without_edit_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    controls = ConnectionControls(tmp_path, clock=lambda: 1_000.0)
    controls._directory()
    path = controls.path("ft", "default")
    marker = controls.marker(path)
    path.write_text(json.dumps({"revision": "legacy-1", "phase": 0}))
    path.chmod(0o600)
    assert not marker.exists()

    lock_calls: list[Path] = []
    real_exclusive_lock = __import__(
        "newsclip.connection_controls", fromlist=["exclusive_lock"]
    ).exclusive_lock

    def tracking_lock(lock_path: Path, *, timeout_seconds: float):
        lock_calls.append(lock_path)
        return real_exclusive_lock(lock_path, timeout_seconds=timeout_seconds)

    monkeypatch.setattr("newsclip.connection_controls.exclusive_lock", tracking_lock)

    value = controls.status("ft", "default")
    assert value["revision"] == "legacy-1"
    assert marker.exists()
    assert lock_calls == [path.with_suffix(".lock")]

    # Removing the marker again simulates a legacy unadopted record entered via edit().
    # edit() already holds the record lock and must adopt without deadlocking.
    marker.unlink()
    lock_calls.clear()
    with controls.edit("ft", "default") as state:
        state["revision"] = "legacy-2"

    assert marker.exists()
    assert lock_calls == [path.with_suffix(".lock")]
    assert controls.status("ft", "default")["revision"] == "legacy-2"


def test_observed_unmarked_disconnect_disappearing_during_adoption_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from newsclip.errors import PersistenceError

    controls = ConnectionControls(
        tmp_path, clock=lambda: 1_000.0, require_existing=False
    )
    controls._directory()
    path = controls.path("ft", "default")
    path.write_text(json.dumps({"revision": "disconnect-1", "phase": 2}))
    path.chmod(0o600)

    real_exclusive_lock = __import__(
        "newsclip.connection_controls", fromlist=["exclusive_lock"]
    ).exclusive_lock

    def unlink_on_lock(lock_path: Path, *, timeout_seconds: float):
        if path.exists():
            path.unlink()
        return real_exclusive_lock(lock_path, timeout_seconds=timeout_seconds)

    monkeypatch.setattr("newsclip.connection_controls.exclusive_lock", unlink_on_lock)

    with pytest.raises(PersistenceError, match="missing"):
        controls.status("ft", "default")

    # Subsequent reads must stay fail-closed because the barrier marker persisted.
    assert controls.marker(path).exists()
    with pytest.raises(PersistenceError, match="missing"):
        controls.status("ft", "default")


def test_disappearance_between_lstat_and_read_fails_closed_persistently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from newsclip.errors import PersistenceError

    controls = ConnectionControls(
        tmp_path, clock=lambda: 1_000.0, require_existing=False
    )
    controls._directory()
    path = controls.path("ft", "default")
    path.write_text(json.dumps({"revision": "disconnect-2", "phase": 2}))
    path.chmod(0o600)

    def unlink_and_raise(target: Path, *, max_bytes: int = 4096):
        if target.exists():
            target.unlink()
        raise FileNotFoundError(target)

    monkeypatch.setattr(
        "newsclip.connection_controls.read_private_file", unlink_and_raise
    )

    with pytest.raises(PersistenceError, match="missing"):
        controls.status("ft", "default")

    assert controls.marker(path).exists()
    with pytest.raises(PersistenceError, match="missing"):
        controls.status("ft", "default")


def test_publication_distinguishes_interactive_window_from_disconnect(
    tmp_path: Path,
) -> None:
    from newsclip.errors import SessionRequiredError

    controls = ConnectionControls(tmp_path, clock=lambda: 1_000.0)
    controls.initialize("ft", "default")
    controls.begin("ft", "default")

    with (
        pytest.raises(SessionRequiredError, match="connection_interactive"),
        controls.publication("ft", "default", authority=True),
    ):
        pass

    revision = controls.suspend("ft", "default")
    assert revision is not None
    with (
        pytest.raises(SessionRequiredError, match="connection_disconnected"),
        controls.publication("ft", "default", authority=True),
    ):
        pass


def test_disappearance_during_contended_lock_fails_closed_on_both_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from newsclip.errors import PersistenceError
    from newsclip.private_state import exclusive_lock as real_exclusive_lock

    def short_lock(lock_path: Path, *, timeout_seconds: float):
        del timeout_seconds
        return real_exclusive_lock(lock_path, timeout_seconds=0.05)

    # Path 1: Disappearance between lstat() and read_private_file() while lock held.
    root1 = tmp_path / "p1"
    controls1 = ConnectionControls(root1, clock=lambda: 1_000.0, require_existing=False)
    controls1._directory()
    path1 = controls1.path("ft", "default")
    path1.write_text(json.dumps({"revision": "disconnect-lock-1", "phase": 2}))
    path1.chmod(0o600)

    def unlink_and_raise(target: Path, *, max_bytes: int = 4096):
        del max_bytes
        if target.exists():
            target.unlink()
        raise FileNotFoundError(target)

    monkeypatch.setattr(
        "newsclip.connection_controls.read_private_file", unlink_and_raise
    )
    monkeypatch.setattr("newsclip.connection_controls.exclusive_lock", short_lock)

    with (
        real_exclusive_lock(path1.with_suffix(".lock"), timeout_seconds=1),
        pytest.raises(PersistenceError, match="missing"),
    ):
        controls1.status("ft", "default")

    assert controls1.marker(path1).exists()
    fresh1 = ConnectionControls(root1, clock=lambda: 1_000.0, require_existing=False)
    with pytest.raises(PersistenceError, match="missing"):
        fresh1.require_active("ft", "default")

    # Path 2: Legacy phase-2 read succeeds, then file vanishes while lock times out.
    monkeypatch.undo()
    monkeypatch.setattr("newsclip.connection_controls.exclusive_lock", short_lock)
    root2 = tmp_path / "p2"
    controls2 = ConnectionControls(root2, clock=lambda: 1_000.0, require_existing=False)
    controls2._directory()
    path2 = controls2.path("ft", "default")
    path2.write_text(json.dumps({"revision": "disconnect-lock-2", "phase": 2}))
    path2.chmod(0o600)

    def unlink_then_contend(lock_path: Path, *, timeout_seconds: float):
        if path2.exists():
            path2.unlink()
        return short_lock(lock_path, timeout_seconds=timeout_seconds)

    monkeypatch.setattr(
        "newsclip.connection_controls.exclusive_lock", unlink_then_contend
    )

    with (
        real_exclusive_lock(path2.with_suffix(".lock"), timeout_seconds=1),
        pytest.raises(PersistenceError, match="verified"),
    ):
        controls2.status("ft", "default")

    assert controls2.marker(path2).exists()
    fresh2 = ConnectionControls(root2, clock=lambda: 1_000.0, require_existing=False)
    with pytest.raises(PersistenceError, match="missing"):
        fresh2.require_active("ft", "default")
