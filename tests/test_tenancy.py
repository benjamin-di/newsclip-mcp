import json
import os

import pytest
from signin_window.state import PrivateStateError

from newsclip.tenancy import add_proxy_user, add_user, load_users


def test_proxy_users_have_no_native_authentication_capability(tmp_path):
    registry = tmp_path / "users.json"
    for name in ("alice", "bob"):
        add_proxy_user(registry, name)
    users = load_users(registry)
    assert [user.id for user in users] == ["alice", "bob"]
    assert all(
        not user.accepts(value)
        for user in users
        for value in ("", "alice", "None", "synthetic-token")
    )
    assert json.loads(registry.read_text())["users"][0]["token_sha256"] is None
    assert registry.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="exists"):
        add_proxy_user(registry, "alice")
    # Enabling a native token is an explicit administrative action.
    token_file = tmp_path / "alice.token"
    add_user(registry, "alice", token_file, rotate=True)
    assert next(user for user in load_users(registry) if user.id == "alice").accepts(
        token_file.read_text().strip()
    )
    assert (
        next(user for user in load_users(registry) if user.id == "bob").token_sha256
        is None
    )


@pytest.mark.parametrize("kind", ["fifo", "symlink", "oversized"])
def test_registry_cannot_block_or_redirect_authentication(tmp_path, kind):
    path = tmp_path / "users.json"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "symlink":
        target = tmp_path / "other"
        target.write_text('{"version":1,"users":[]}')
        path.symlink_to(target)
    else:
        path.write_bytes(b" " * (1024 * 1024 + 1))
    with pytest.raises(PrivateStateError):
        load_users(path)


def test_archive_and_auto_archive_env_flags_fail_closed(monkeypatch, tmp_path):
    from newsclip.tenancy import (
        archive_file_path,
        auto_archive_get_enabled,
        shared_archive_enabled,
        user_scope,
    )

    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv("NEWSCLIP_SHARED_ARCHIVE", raising=False)
    monkeypatch.delenv("NEWSCLIP_AUTO_ARCHIVE_GET", raising=False)
    assert not shared_archive_enabled()
    assert not auto_archive_get_enabled()
    with user_scope("alice"):
        assert archive_file_path() == tmp_path / "data/users/alice/archive.sqlite3"

    for truthy in ("1", "true", "TRUE", "yes", "on"):
        monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", truthy)
        monkeypatch.setenv("NEWSCLIP_AUTO_ARCHIVE_GET", truthy)
        assert shared_archive_enabled()
        assert auto_archive_get_enabled()
        with user_scope("alice"):
            assert archive_file_path() == tmp_path / "data/archive.sqlite3"

    for falsy in ("", "0", "false", "no", "off"):
        monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", falsy)
        monkeypatch.setenv("NEWSCLIP_AUTO_ARCHIVE_GET", falsy)
        assert not shared_archive_enabled()
        assert not auto_archive_get_enabled()

    for invalid in ("maybe", "2", "shared"):
        monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", invalid)
        with pytest.raises(ValueError, match="NEWSCLIP_SHARED_ARCHIVE"):
            shared_archive_enabled()
        monkeypatch.delenv("NEWSCLIP_SHARED_ARCHIVE", raising=False)
        monkeypatch.setenv("NEWSCLIP_AUTO_ARCHIVE_GET", invalid)
        with pytest.raises(ValueError, match="NEWSCLIP_AUTO_ARCHIVE_GET"):
            auto_archive_get_enabled()


def test_shared_archive_readonly_path_requires_shared_archive(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from newsclip.tenancy import shared_archive_readonly_path

    monkeypatch.delenv("NEWSCLIP_SHARED_ARCHIVE", raising=False)
    monkeypatch.delenv("NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH", raising=False)
    assert shared_archive_readonly_path() is None

    readonly_target = tmp_path / "shared-archive" / "archive.sqlite3"
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH", str(readonly_target))
    with pytest.raises(
        ValueError, match="NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH requires"
    ):
        shared_archive_readonly_path()

    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", "1")
    assert shared_archive_readonly_path() == readonly_target
