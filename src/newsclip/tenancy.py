"""User identity and private storage boundaries for standalone installations."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from signin_window.state import read_private_file

from .private_state import atomic_private_write, exclusive_lock

_USER = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
_CURRENT_USER: ContextVar[str | None] = ContextVar("newsclip_user", default=None)
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"", "0", "false", "no", "off"})


def _parse_bool_env(name: str) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return False
    normalized = raw.strip().lower()
    if normalized in _FALSE_VALUES:
        return False
    if normalized in _TRUE_VALUES:
        return True
    raise ValueError(f"{name} must be a boolean (0/1, false/true)")


def shared_archive_enabled() -> bool:
    return _parse_bool_env("NEWSCLIP_SHARED_ARCHIVE")


def auto_archive_get_enabled() -> bool:
    return _parse_bool_env("NEWSCLIP_AUTO_ARCHIVE_GET")


def archive_file_path() -> Path:
    if shared_archive_enabled():
        with user_scope(None):
            return (
                application_root("NEWSCLIP_DATA_HOME", ".local/share")
                / "archive.sqlite3"
            )
    return application_root("NEWSCLIP_DATA_HOME", ".local/share") / "archive.sqlite3"


def shared_archive_readonly_path() -> Path | None:
    raw = os.environ.get("NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH")
    if raw is None or not raw.strip():
        return None
    if not shared_archive_enabled():
        raise ValueError(
            "NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH requires NEWSCLIP_SHARED_ARCHIVE=1"
        )
    return Path(raw.strip()).expanduser()


def require_user(value: str) -> str:
    if not isinstance(value, str) or _USER.fullmatch(value) is None:
        raise ValueError(
            "user id must start with a letter and use 1–48 lowercase letters, "
            "digits, _ or -"
        )
    return value


@contextmanager
def user_scope(user: str | None) -> Iterator[None]:
    """Scope construction and callbacks without changing process environment."""

    token = _CURRENT_USER.set(require_user(user) if user is not None else None)
    try:
        yield
    finally:
        _CURRENT_USER.reset(token)


def application_root(environment_name: str, fallback: str) -> Path:
    configured = os.environ.get(environment_name)
    root = (
        Path(configured).expanduser()
        if configured
        else Path.home() / fallback / "newsclip"
    )
    return scope_path(root)


def current_user() -> str | None:
    return _CURRENT_USER.get()


def scope_path(root: Path) -> Path:
    user = current_user()
    return root if user is None else root / "users" / user


@dataclass(frozen=True)
class User:
    id: str
    token_sha256: str | None

    def accepts(self, token: str) -> bool:
        return self.token_sha256 is not None and hmac.compare_digest(
            self.token_sha256, hashlib.sha256(token.encode()).hexdigest()
        )


def load_users(path: Path) -> tuple[User, ...]:
    """Load a fail-closed, bounded registry. Tokens never appear in it."""

    data = json.loads(read_private_file(path, max_bytes=1024 * 1024))
    if (
        not isinstance(data, dict)
        or data.get("version") != 1
        or set(data) != {"version", "users"}
    ):
        raise ValueError("invalid user registry")
    rows = data["users"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 100:
        raise ValueError("configure between 1 and 100 users")
    users: list[User] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "token_sha256"}:
            raise ValueError("invalid user registry entry")
        identifier = require_user(row["id"])
        digest = row["token_sha256"]
        if digest is not None and (
            not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None
        ):
            raise ValueError("invalid token hash")
        if any(
            user.id == identifier
            or (digest is not None and user.token_sha256 == digest)
            for user in users
        ):
            raise ValueError("duplicate user or token")
        users.append(User(identifier, digest))
    return tuple(users)


def add_proxy_user(path: Path, identifier: str) -> None:
    """Register a trusted-proxy identity with no native bearer credential."""

    identifier = require_user(identifier)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with exclusive_lock(path.with_suffix(".lock"), timeout_seconds=10):
        users = list(load_users(path)) if path.exists() else []
        if any(user.id == identifier for user in users):
            raise ValueError("user exists")
        if len(users) >= 100:
            raise ValueError("at most 100 users are supported")
        users.append(User(identifier, None))
        atomic_private_write(
            path,
            json.dumps(
                {"version": 1, "users": [vars(user) for user in users]}
            ).encode(),
        )


def add_user(
    path: Path, identifier: str, token_file: Path, *, rotate: bool = False
) -> None:
    """Create a token in a private file; refuse to overwrite unrelated files."""

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with exclusive_lock(path.with_suffix(".lock"), timeout_seconds=10):
        _add_user(path, identifier, token_file, rotate=rotate)


def _add_user(path: Path, identifier: str, token_file: Path, *, rotate: bool) -> None:
    identifier = require_user(identifier)
    users = list(load_users(path)) if path.exists() else []
    existing = next((user for user in users if user.id == identifier), None)
    if existing and not rotate:
        raise ValueError("user exists; use --rotate to replace their token")
    if token_file.exists() or token_file.is_symlink():
        raise ValueError("token file already exists; choose a new path")
    if not existing and len(users) >= 100:
        raise ValueError("at most 100 users are supported")
    token = secrets.token_urlsafe(32)
    token_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(token + "\n")
    replacement = User(identifier, hashlib.sha256(token.encode()).hexdigest())
    users = [user for user in users if user.id != identifier] + [replacement]
    try:
        atomic_private_write(
            path,
            json.dumps(
                {"version": 1, "users": [vars(user) for user in users]}
            ).encode(),
        )
    except BaseException:
        token_file.unlink()
        raise
