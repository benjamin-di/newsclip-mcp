"""Prove rollback to the previous release on disposable synthetic state.

The previous release's code and locked dependencies are exported from its tag
into an isolated virtualenv and run in a separate interpreter against state
written by this source, and the other way round. The receipt is
`.artifacts/rollback-check.json` (see fleet release_compatibility).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / ".artifacts"
RECEIPT = ARTIFACTS / "rollback-check.json"
EVIDENCE = ARTIFACTS / "rollback-check" / "evidence.json"

SEMVER_EXACT = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SEMVER_PREFIX = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
TAG_SEMVER = re.compile(r"^v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$")

SID_ACTIVE = "A" * 43
SID_PENDING = "P" * 43
SID_REVOKED = "R" * 43
SID_ROLLBACK = "B" * 43
SID_NEXT = "N" * 43
FIXED_NOW = 1_800_000_000.0
SYNTHETIC_ARTICLE_ID = "22222222-2222-4222-8222-222222222222"
SYNTHETIC_ARTICLE_URL = f"https://www.ft.com/content/{SYNTHETIC_ARTICLE_ID}"

SIDE = r"""
import importlib.metadata
import json
import sqlite3
import sys
from pathlib import Path

import newsclip
from newsclip.connection_controls import ConnectionControls
from signin_window.oidc import BrowserStore

op = sys.argv[1]
state_dir = Path(sys.argv[2])
expected_root = Path(sys.argv[3]).resolve()
if not Path(newsclip.__file__).resolve().is_relative_to(expected_root):
    raise SystemExit(f"unexpected module path: {newsclip.__file__}")
sw_version = importlib.metadata.version("signin-window")
now = float(sys.argv[4])

def store():
    return BrowserStore(state_dir / "connections-browser", clock=lambda: now)

def controls(require_existing=False):
    return ConnectionControls(
        state_dir / "user", clock=lambda: now, require_existing=require_existing
    )

def tables(s):
    with sqlite3.connect(s.path) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        return sorted(r[0] for r in rows)

out = {"signin_window": sw_version}
if op == "seed-sessions":
    s = store()
    s.save(
        sys.argv[5],
        {"issuer": "https://id.example", "sub": "owner-a", "expires": now + 3600},
    )
    s.save(
        sys.argv[6],
        {
            "_state_abc": {"nonce": "n1"},
            "next": "/connections/",
            "pending_expires": now + 600,
        },
    )
    out["tables"] = tables(s)
elif op == "seed-with-revocation":
    s = store()
    s.save_if_not_revoked(
        sys.argv[5],
        {
            "issuer": "https://id.example",
            "sub": "owner-a",
            "expires": now + 3600,
            "_family": "fam-active",
        },
    )
    s.save_if_not_revoked(
        sys.argv[6],
        {
            "_state_xyz": {"nonce": "n2"},
            "next": "/connections/",
            "pending_expires": now + 600,
        },
    )
    s.save_if_not_revoked(
        sys.argv[7],
        {
            "issuer": "https://id.example",
            "sub": "owner-b",
            "expires": now + 3600,
            "_family": "fam-revoked",
        },
    )
    s.revoke(sys.argv[7])
    out["tables"] = tables(s)
    with sqlite3.connect(s.path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM revocations").fetchone()[0]
        out["revocations"] = count
elif op == "read-sessions":
    s = store()
    out["tables"] = tables(s)
    out["loaded"] = {sid: s.load(sid) for sid in sys.argv[5:]}
elif op == "write-and-delete":
    s = store()
    s.save(
        sys.argv[5],
        {"issuer": "https://id.example", "sub": "owner-prev", "expires": now + 3600},
    )
    s.delete(sys.argv[6])
    out["loaded"] = s.load(sys.argv[5])
    out["deleted"] = s.load(sys.argv[6])
elif op == "rotate-and-revoke":
    s = store()
    ok = s.save_if_not_revoked(
        sys.argv[6],
        {
            "issuer": "https://id.example",
            "sub": "owner-prev",
            "expires": now + 3600,
            "_family": "fam-rot",
        },
        old_sid=sys.argv[5],
    )
    out["rotated"] = ok
    out["loaded_new"] = s.load(sys.argv[6])
    out["loaded_old"] = s.load(sys.argv[5])
    s.revoke(sys.argv[6])
    out["after_revoke"] = s.load(sys.argv[6])
elif op == "controls-init":
    cs = controls(require_existing=False)
    cs.initialize("ft")
    marker = cs.marker(cs.path("ft"))
    out["control"] = cs.status("ft")
    out["marker_name"] = marker.name
    out["marker_exists"] = marker.is_file()
elif op == "controls-read":
    cs = controls(require_existing=True)
    marker = cs.marker(cs.path("ft"))
    out["control"] = cs.status("ft")
    out["marker_name"] = marker.name
    out["marker_exists"] = marker.is_file()
    if len(sys.argv) > 5:
        out["disconnect_current"] = cs.disconnect_current("ft", "default", sys.argv[5])
elif op == "controls-suspend":
    cs = controls(require_existing=True)
    rev = cs.suspend("ft")
    out["revision"] = rev
    out["control"] = cs.status("ft")
    out["disconnect_current"] = cs.disconnect_current("ft", "default", rev)
elif op == "controls-finish-disconnect":
    cs = controls(require_existing=True)
    cs.disconnected("ft", revision=sys.argv[5])
    out["control"] = cs.status("ft")
elif op == "controls-marker-fail-closed":
    from newsclip.errors import PersistenceError

    cs = controls(require_existing=False)
    path = cs.path("ft", "secondary")
    marker = cs.marker(path)
    if sys.argv[5] == "init":
        cs.initialize("ft", "secondary")
        path.unlink()
        out["marker_name"] = marker.name
        out["marker_exists"] = marker.is_file()
    elif sys.argv[5] == "verify":
        failed_closed = False
        try:
            cs.status("ft", "secondary")
        except PersistenceError:
            failed_closed = True
        out["failed_closed"] = failed_closed
        out["marker_name"] = marker.name
        out["marker_exists"] = marker.is_file()
    else:
        raise SystemExit(f"unknown marker mode: {sys.argv[5]}")
elif op == "sharing-setup":
    from newsclip.subscription_access import SubscriptionAccess

    sharing_root = state_dir / "sharing"
    sharing_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    users_path = sharing_root / "users.json"
    users_path.write_text(
        json.dumps(
            {
                "version": 1,
                "users": [
                    {"id": "alice", "token_sha256": None},
                    {"id": "bob", "token_sha256": None},
                ],
            }
        ),
        encoding="utf-8",
    )
    users_path.chmod(0o600)
    access = SubscriptionAccess(sharing_root, users_path)
    access.bootstrap(["ft"])
    access.share("alice", "ft", "bob", expected=None)
    row_b, offers_b, unavailable_b = access.view("bob", "ft")
    grant_rev = dict(offers_b)["alice"]
    access.choose(
        "bob", "ft", "alice", expected=row_b["revision"], grant=grant_rev
    )
    admitted = access.admit("bob", "ft")
    row_b_after, _, _ = access.view("bob", "ft")
    out["marker_exists"] = access.marker.is_file()
    out["unavailable"] = unavailable_b
    out["grant"] = grant_rev
    out["admitted_owner"] = admitted.owner
    out["bob_selection"] = row_b_after["selection"]
elif op == "sharing-read-and-rotate":
    from newsclip.subscription_access import SubscriptionAccess

    sharing_root = state_dir / "sharing"
    users_path = sharing_root / "users.json"
    expected_grant = sys.argv[5]
    access = SubscriptionAccess(sharing_root, users_path)
    admitted = access.admit("bob", "ft")
    _, offers_before, unavailable = access.view("bob", "ft")
    access.revoke("alice", "ft", "bob", expected=expected_grant, leaving=True)
    row_after_revoke, offers_after_revoke, _ = access.view("bob", "ft")
    access.share("alice", "ft", "bob", expected=None)
    _, offers_after_reshare, _ = access.view("bob", "ft")
    out["marker_exists"] = access.marker.is_file()
    out["unavailable"] = unavailable
    out["admitted_owner"] = admitted.owner
    out["offers_before"] = offers_before
    out["selection_after_revoke"] = row_after_revoke["selection"]
    out["offers_after_revoke"] = offers_after_revoke
    out["new_grant"] = dict(offers_after_reshare)["alice"]
elif op == "sharing-verify":
    from newsclip.subscription_access import SubscriptionAccess

    sharing_root = state_dir / "sharing"
    users_path = sharing_root / "users.json"
    expected_grant = sys.argv[5]
    access = SubscriptionAccess(sharing_root, users_path)
    row_b, offers_b, unavailable = access.view("bob", "ft")
    access.choose(
        "bob", "ft", "alice", expected=row_b["revision"], grant=expected_grant
    )
    admitted = access.admit("bob", "ft")
    out["marker_exists"] = access.marker.is_file()
    out["unavailable"] = unavailable
    out["offers"] = offers_b
    out["admitted_owner"] = admitted.owner
elif op == "archive-publish":
    import stat
    from datetime import UTC, datetime

    from newsclip.archive import ArchiveStore
    from newsclip.models import (
        AccessState,
        ArticleAssessment,
        ExtractedArticle,
        RawFetch,
    )
    from newsclip.providers import FTProvider, ProviderRegistry
    from newsclip.service import build_article

    article_id = sys.argv[5]
    article_url = sys.argv[6]
    retrieved_at = datetime.fromtimestamp(now, UTC)
    raw_html = (
        b"<html><head><title>Synthetic Rollback Headline</title></head>"
        b"<body><article><p>Synthetic body paragraph for rollback verification."
        b"</p></article></body></html>"
    )
    fetch = RawFetch(
        requested_url=article_url,
        final_url=article_url,
        http_status=200,
        content_type="text/html; charset=utf-8",
        retrieved_at=retrieved_at,
        session_cookie_present=True,
        raw_html=raw_html,
    )
    body = "Synthetic body paragraph for rollback verification."
    extraction = ExtractedArticle(
        body_markdown=body,
        word_count=len(body.split()),
        metadata={
            "title": "Synthetic Rollback Headline",
            "author": "Synthetic Reporter",
        },
    )
    assessment = ArticleAssessment(
        access_state=AccessState.FULL,
        provider_article_id=article_id,
        canonical_url=article_url,
        identity_match=True,
        word_count=len(body.split()),
        session_cookie_present=True,
        reason="synthetic_full_article",
    )
    provider = FTProvider()
    article = build_article(
        provider,
        fetch,
        extraction,
        assessment,
        extractor_name="synthetic",
        extractor_version="1.0",
    )
    live_path = state_dir / "archive" / "archive.sqlite3"
    ro_path = state_dir / "shared-ro" / "archive.sqlite3"
    archive = ArchiveStore(
        live_path,
        registry=ProviderRegistry((provider,)),
        readonly_export_path=ro_path,
    )
    saved = archive.save("ft", article, fetch, assessment, extraction)
    rejected_sentinel = b"SYNTHETIC_REJECTED_DIAGNOSTIC_HTML_SENTINEL"
    rejected_url = "https://www.ft.com/content/33333333-3333-4333-8333-333333333333"
    rejected_fetch = RawFetch(
        requested_url=rejected_url,
        final_url=rejected_url,
        http_status=403,
        content_type="text/html",
        retrieved_at=retrieved_at,
        session_cookie_present=False,
        raw_html=b"<html><body>" + rejected_sentinel + b"</body></html>",
    )
    rejected_assessment = ArticleAssessment(
        access_state=AccessState.AUTH_REQUIRED,
        provider_article_id="33333333-3333-4333-8333-333333333333",
        canonical_url=rejected_url,
        identity_match=True,
        word_count=4,
        session_cookie_present=False,
        reason="synthetic_rejected_auth",
    )
    rejected_extraction = ExtractedArticle(
        body_markdown="Sign in to continue reading.",
        metadata={"headline": "Sign in required"},
        word_count=5,
    )
    saved_rejected = archive.save(
        "ft", None, rejected_fetch, rejected_assessment, rejected_extraction
    )
    assert saved_rejected is None
    with sqlite3.connect(live_path.as_uri() + "?mode=ro", uri=True) as live_conn:
        live_fetch_count = live_conn.execute("SELECT COUNT(*) FROM fetches").fetchone()[
            0
        ]
    published = archive.publish_readonly_snapshot()
    assert saved is not None and published is not None
    with sqlite3.connect(published.as_uri() + "?mode=ro", uri=True) as conn:
        conn.execute("PRAGMA query_only=ON")
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
        fetch_count = conn.execute("SELECT COUNT(*) FROM fetches").fetchone()[0]
        fetch_columns = [
            row[1] for row in conn.execute("PRAGMA table_info(fetches)").fetchall()
        ]
    out["article_id"] = saved.id
    out["headline"] = saved.headline
    out["published"] = published.is_file()
    out["mode"] = oct(stat.S_IMODE(published.stat().st_mode))
    out["journal_mode"] = journal_mode
    out["live_fetch_count"] = live_fetch_count
    out["fetch_count"] = fetch_count
    out["has_raw_html_gzip"] = "raw_html_gzip" in fetch_columns
    out["sentinel_present"] = rejected_sentinel in published.read_bytes()
    out["wal_exists"] = Path(f"{published}-wal").exists()
    out["shm_exists"] = Path(f"{published}-shm").exists()
elif op == "archive-read":
    import stat

    from newsclip.archive import ArchiveStore
    from newsclip.providers import FTProvider, ProviderRegistry

    article_id = sys.argv[5]
    republish = len(sys.argv) > 6 and sys.argv[6] == "republish"
    rejected_sentinel = b"SYNTHETIC_REJECTED_DIAGNOSTIC_HTML_SENTINEL"
    live_path = state_dir / "archive" / "archive.sqlite3"
    ro_path = state_dir / "shared-ro" / "archive.sqlite3"
    with sqlite3.connect(ro_path.as_uri() + "?mode=ro", uri=True) as conn:
        conn.execute("PRAGMA query_only=ON")
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
        ro_rows = [
            list(row)
            for row in conn.execute(
                "SELECT id, headline FROM articles ORDER BY id"
            ).fetchall()
        ]
    archive = ArchiveStore(
        live_path,
        registry=ProviderRegistry((FTProvider(),)),
        readonly_export_path=ro_path if republish else None,
    )
    live_article = archive.get(article_id)
    republished = False
    if republish:
        published = archive.publish_readonly_snapshot()
        republished = published is not None and published.is_file()
    with sqlite3.connect(ro_path.as_uri() + "?mode=ro", uri=True) as conn:
        conn.execute("PRAGMA query_only=ON")
        fetch_count = conn.execute("SELECT COUNT(*) FROM fetches").fetchone()[0]
        fetch_columns = [
            row[1] for row in conn.execute("PRAGMA table_info(fetches)").fetchall()
        ]
    out["journal_mode"] = journal_mode
    out["ro_rows"] = ro_rows
    out["live_id"] = live_article.id
    out["live_headline"] = live_article.headline
    out["mode"] = oct(stat.S_IMODE(ro_path.stat().st_mode))
    out["republished"] = republished
    out["fetch_count"] = fetch_count
    out["has_raw_html_gzip"] = "raw_html_gzip" in fetch_columns
    out["sentinel_present"] = rejected_sentinel in ro_path.read_bytes()
    out["wal_exists"] = Path(f"{ro_path}-wal").exists()
    out["shm_exists"] = Path(f"{ro_path}-shm").exists()
elif op == "app-read":
    from newsclip.providers import FTProvider
    from newsclip.sessions import SessionStore

    recipe = FTProvider().login_recipe
    sess_store = SessionStore(state_dir / "user", recipes={"ft": recipe}, http=None)
    health = sess_store.status("ft")
    artifact = sess_store.get_valid_session("ft")
    out["provider"] = health.provider
    out["status"] = health.status.value
    out["generation"] = str(artifact.generation_id)
else:
    raise SystemExit(f"unknown op: {op}")

print(json.dumps(out, sort_keys=True))
"""


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def require(condition: bool, message: object = "rollback check failed") -> None:
    if not condition:
        raise AssertionError(str(message))


def normalize_version(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("v"):
        cleaned = cleaned[1:]
    if not SEMVER_EXACT.fullmatch(cleaned):
        raise ValueError(f"invalid release version: {raw!r}")
    return cleaned


def parse_semver(version: str) -> tuple[int, int, int]:
    match = SEMVER_PREFIX.match(version.strip())
    if not match:
        raise ValueError(f"invalid semver string: {version!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def expected_browser_store_tables(signin_window_version: str) -> set[str]:
    if parse_semver(signin_window_version) < (0, 10, 0):
        return {"sessions"}
    return {"sessions", "revocations", "session_families"}


def is_compatible_current_signin_window(signin_window_version: str) -> bool:
    parsed = parse_semver(signin_window_version)
    return (1, 1, 0) <= parsed < (2, 0, 0)


def resolve_previous_version(
    compatibility: dict,
    *,
    cli_previous: str | None = None,
    env_previous: str | None = None,
    head_sha: str | None = None,
    git_runner: Callable[..., str] = git,
) -> str:
    if cli_previous:
        return normalize_version(cli_previous)
    if env_previous:
        return normalize_version(env_previous)

    rollback_versions = (compatibility.get("state") or {}).get(
        "rollback_versions"
    ) or []
    if rollback_versions:
        normalized = [normalize_version(str(item)) for item in rollback_versions]
        return max(normalized, key=parse_semver)

    raw_tags = git_runner("tag", "--merged", "HEAD", "--list", "v*")
    semver_tags: list[tuple[tuple[int, int, int], str]] = []
    for line in raw_tags.splitlines():
        match = TAG_SEMVER.fullmatch(line.strip())
        if match:
            version = match.group(1)
            semver_tags.append((parse_semver(version), version))
    if not semver_tags:
        raise RuntimeError("no reachable release tag vX.Y.Z found for rollback check")
    semver_tags.sort(reverse=True)
    tag_versions = {version for _, version in semver_tags}

    head = head_sha or git_runner("rev-parse", "HEAD")
    declared = compatibility.get("version")
    if (
        isinstance(declared, str)
        and SEMVER_EXACT.fullmatch(declared)
        and declared in tag_versions
    ):
        tag_sha = git_runner("rev-parse", f"v{declared}^{{commit}}")
        if head != tag_sha:
            return declared
        declared_tuple = parse_semver(declared)
        for parsed, version in semver_tags:
            if parsed < declared_tuple:
                return version
        raise RuntimeError(f"no previous release tag vX.Y.Z found before v{declared}")

    for _, version in semver_tags:
        tag_sha = git_runner("rev-parse", f"v{version}^{{commit}}")
        if head != tag_sha:
            return version
    raise RuntimeError("no previous release tag vX.Y.Z found before HEAD")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prove rollback to the previous release on synthetic state."
    )
    parser.add_argument(
        "--previous",
        default=None,
        help="Override previous release version (X.Y.Z or vX.Y.Z).",
    )
    return parser.parse_args(argv)


class Check:
    def __init__(self, previous_root: Path, previous_py: Path, state: Path):
        self.sides = {
            "previous": (previous_py, previous_root),
            "current": (Path(sys.executable), ROOT),
        }
        self.state = state
        self.log: list[dict] = []

    def run(self, side: str, op: str, *args: str) -> dict:
        python_bin, root = self.sides[side]
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        env.pop("PYTHONPATH", None)
        result = subprocess.run(
            [
                str(python_bin),
                "-B",
                "-c",
                SIDE,
                op,
                str(self.state),
                str(root),
                str(FIXED_NOW),
                *args,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.log.append(
            {
                "side": side,
                "op": op,
                "args": list(args),
                "exit": result.returncode,
                "stdout": result.stdout[-4000:],
                "stderr": result.stderr[-4000:],
            }
        )
        if result.returncode:
            raise AssertionError(f"{side} {op} failed: {result.stderr.strip()[-600:]}")
        return json.loads(result.stdout)


def preserved_files(state: Path) -> dict[str, str]:
    target = state / "user" / "sessions" / "ft" / "default.json"
    return {
        str(target.relative_to(state)): hashlib.sha256(target.read_bytes()).hexdigest()
    }


def fresh(base: Path) -> Path:
    state = Path(tempfile.mkdtemp(dir=base))
    state.chmod(0o700)
    sessions_dir = state / "user" / "sessions" / "ft"
    sessions_dir.mkdir(parents=True, mode=0o700)
    (state / "user").chmod(0o700)
    (state / "user" / "sessions").chmod(0o700)
    rec = sessions_dir / "default.json"
    ts = datetime.fromtimestamp(FIXED_NOW, UTC).isoformat()
    rec.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "status": "verified",
                "artifact": {
                    "schema_version": 1,
                    "generation_id": "11111111-1111-4111-8111-111111111111",
                    "provider": "ft",
                    "account_key": "default",
                    "created_at": ts,
                    "verified_at": ts,
                    "user_agent": "Synthetic Browser",
                    "cookies": [
                        {
                            "name": "FTSession_s",
                            "value": "synthetic-cookie",
                            "domain": ".ft.com",
                            "path": "/",
                            "secure": True,
                            "http_only": True,
                        }
                    ],
                },
            }
        )
    )
    rec.chmod(0o600)
    return state


def scenarios(
    previous_root: Path,
    previous_py: Path,
    base: Path,
    *,
    previous_version: str = "0.0.0",
):
    results: dict[str, str] = {}
    checks: list[tuple[str, Check]] = []

    def scenario(name: str, body):
        check = Check(previous_root, previous_py, fresh(base))
        checks.append((name, check))
        try:
            body(check)
        except Exception as error:
            check.log.append({"failure": f"{type(error).__name__}: {error}"})
            results[name] = "failed"
        else:
            results[name] = "passed"

    def upgrade(c: Check):
        seeded = c.run("previous", "seed-sessions", SID_ACTIVE, SID_PENDING)
        seeded_expected = expected_browser_store_tables(seeded["signin_window"])
        if parse_semver(seeded["signin_window"]) < (0, 10, 0):
            require(set(seeded["tables"]) == seeded_expected, seeded)
        else:
            require(set(seeded["tables"]) >= seeded_expected, seeded)
        upgraded = c.run("current", "read-sessions", SID_ACTIVE, SID_PENDING)
        require(
            is_compatible_current_signin_window(upgraded["signin_window"]),
            upgraded,
        )
        require(
            set(upgraded["tables"])
            >= expected_browser_store_tables(upgraded["signin_window"]),
            upgraded["tables"],
        )
        require(upgraded["loaded"][SID_ACTIVE]["sub"] == "owner-a", upgraded["loaded"])
        require(
            upgraded["loaded"][SID_PENDING]["_state_abc"] == {"nonce": "n1"},
            upgraded["loaded"],
        )

    def previous_read(c: Check):
        seeded = c.run(
            "current", "seed-with-revocation", SID_ACTIVE, SID_PENDING, SID_REVOKED
        )
        require(
            is_compatible_current_signin_window(seeded["signin_window"]),
            seeded,
        )
        require(
            set(seeded["tables"])
            >= expected_browser_store_tables(seeded["signin_window"]),
            seeded["tables"],
        )
        require(seeded["revocations"] >= 1, seeded)
        seen = c.run("previous", "read-sessions", SID_ACTIVE, SID_PENDING, SID_REVOKED)
        require(
            set(seen["tables"]) >= expected_browser_store_tables(seen["signin_window"]),
            seen,
        )
        require(seen["loaded"][SID_ACTIVE]["sub"] == "owner-a", seen["loaded"])
        require(
            seen["loaded"][SID_PENDING]["_state_xyz"] == {"nonce": "n2"}, seen["loaded"]
        )
        require(seen["loaded"][SID_REVOKED] == {}, seen["loaded"])

    def previous_write(c: Check):
        c.run("current", "seed-with-revocation", SID_ACTIVE, SID_PENDING, SID_REVOKED)
        written = c.run("previous", "write-and-delete", SID_ROLLBACK, SID_ACTIVE)
        require(written["loaded"]["sub"] == "owner-prev", written)
        require(written["deleted"] == {}, written)
        seen = c.run("current", "read-sessions", SID_ROLLBACK, SID_ACTIVE, SID_PENDING)
        require(seen["loaded"][SID_ROLLBACK]["sub"] == "owner-prev", seen["loaded"])
        require(seen["loaded"][SID_ACTIVE] == {}, seen["loaded"])
        require(
            seen["loaded"][SID_PENDING]["_state_xyz"] == {"nonce": "n2"}, seen["loaded"]
        )
        rotated = c.run("current", "rotate-and-revoke", SID_ROLLBACK, SID_NEXT)
        require(rotated["rotated"] is True, rotated)
        require(rotated["loaded_old"] == {}, rotated)
        require(rotated["loaded_new"]["sub"] == "owner-prev", rotated)
        require(rotated["after_revoke"] == {}, rotated)

    def controls(c: Check):
        created_res = c.run("current", "controls-init")
        created = created_res["control"]
        require(created_res["marker_exists"] is True, created_res)
        require(
            created_res["marker_name"].startswith(".connection-ft-")
            and created_res["marker_name"].endswith("-initialized"),
            created_res,
        )
        seen_res = c.run("previous", "controls-read")
        require(seen_res["control"] == created, (seen_res, created_res))
        require(seen_res["marker_exists"] is True, seen_res)
        require(seen_res["marker_name"] == created_res["marker_name"], seen_res)

        # Pending disconnect (phase=2) round-trip across current -> previous -> current.
        suspended = c.run("current", "controls-suspend")
        require(suspended["control"]["phase"] == 2, suspended)
        require(suspended["disconnect_current"] is True, suspended)
        prev_pending = c.run("previous", "controls-read", suspended["revision"])
        require(prev_pending["control"] == suspended["control"], prev_pending)
        require(prev_pending["disconnect_current"] is True, prev_pending)
        updated = c.run(
            "previous", "controls-finish-disconnect", suspended["revision"]
        )["control"]
        require(updated["phase"] == 1, updated)
        after = c.run("current", "controls-read")
        require(after["control"] == updated, (after, updated))
        require(after["marker_exists"] is True, after)

        # Adopted .connection-*-initialized marker fails closed across versions.
        marker_init = c.run("current", "controls-marker-fail-closed", "init")
        require(marker_init["marker_exists"] is True, marker_init)
        prev_closed = c.run("previous", "controls-marker-fail-closed", "verify")
        require(prev_closed["failed_closed"] is True, prev_closed)
        require(prev_closed["marker_name"] == marker_init["marker_name"], prev_closed)
        curr_closed = c.run("current", "controls-marker-fail-closed", "verify")
        require(curr_closed["failed_closed"] is True, curr_closed)

        # SubscriptionAccess sharing grants round-trip across current <-> previous.
        shared = c.run("current", "sharing-setup")
        require(shared["marker_exists"] is True, shared)
        require(shared["unavailable"] is False, shared)
        require(shared["admitted_owner"] == "alice", shared)
        rotated_share = c.run("previous", "sharing-read-and-rotate", shared["grant"])
        require(rotated_share["marker_exists"] is True, rotated_share)
        require(rotated_share["unavailable"] is False, rotated_share)
        require(rotated_share["admitted_owner"] == "alice", rotated_share)
        require(rotated_share["selection_after_revoke"] is None, rotated_share)
        require(rotated_share["offers_after_revoke"] == [], rotated_share)
        verified_share = c.run("current", "sharing-verify", rotated_share["new_grant"])
        require(verified_share["marker_exists"] is True, verified_share)
        require(verified_share["unavailable"] is False, verified_share)
        require(verified_share["admitted_owner"] == "alice", verified_share)

    def journal(c: Check):
        before = preserved_files(c.state)
        prev_app = c.run("previous", "app-read")
        require(
            prev_app["provider"] == "ft" and prev_app["status"] == "verified", prev_app
        )
        c.run("previous", "seed-sessions", SID_ACTIVE, SID_PENDING)
        c.run("current", "read-sessions", SID_ACTIVE, SID_PENDING)
        curr_app = c.run("current", "app-read")
        require(
            curr_app["provider"] == prev_app["provider"]
            and curr_app["status"] == prev_app["status"],
            (curr_app, prev_app),
        )
        c.run("current", "seed-with-revocation", SID_ACTIVE, SID_PENDING, SID_REVOKED)
        c.run("previous", "write-and-delete", SID_ROLLBACK, SID_ACTIVE)
        c.run("current", "read-sessions", SID_ROLLBACK, SID_PENDING)
        after_app = c.run("previous", "app-read")
        require(
            after_app["provider"] == prev_app["provider"]
            and after_app["status"] == prev_app["status"],
            (after_app, prev_app),
        )

        # ArchiveStore readonly snapshot publish/read compatibility and privacy.
        published = c.run(
            "current",
            "archive-publish",
            SYNTHETIC_ARTICLE_ID,
            SYNTHETIC_ARTICLE_URL,
        )
        require(published["published"] is True, published)
        require(published["mode"] == "0o640", published)
        require(published["journal_mode"] == "delete", published)
        require(published["live_fetch_count"] == 2, published)
        require(published["fetch_count"] == 1, published)
        require(published["has_raw_html_gzip"] is False, published)
        require(published["sentinel_present"] is False, published)
        require(published["wal_exists"] is False, published)
        require(published["shm_exists"] is False, published)
        previous_supports_accepted_only = parse_semver(previous_version) >= (2, 7, 0)
        if previous_supports_accepted_only:
            prev_archive = c.run(
                "previous", "archive-read", published["article_id"], "republish"
            )
            require(prev_archive["republished"] is True, prev_archive)
        else:
            # Releases prior to 2.7.0 export full SQLite copies including
            # rejected fetches; rollback to <2.7.0 must keep
            # NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH disabled.
            c.log.append(
                {
                    "note": "readonly_republish_constrained",
                    "previous_version": previous_version,
                    "reason": "previous_predates_accepted_only_export",
                }
            )
            prev_archive = c.run("previous", "archive-read", published["article_id"])
            require(prev_archive["republished"] is False, prev_archive)
        require(prev_archive["journal_mode"] == "delete", prev_archive)
        require(
            prev_archive["ro_rows"]
            == [[published["article_id"], published["headline"]]],
            prev_archive,
        )
        require(prev_archive["live_id"] == published["article_id"], prev_archive)
        require(prev_archive["fetch_count"] == 1, prev_archive)
        require(prev_archive["has_raw_html_gzip"] is False, prev_archive)
        require(prev_archive["sentinel_present"] is False, prev_archive)
        require(prev_archive["mode"] == "0o640", prev_archive)
        require(prev_archive["wal_exists"] is False, prev_archive)
        require(prev_archive["shm_exists"] is False, prev_archive)
        curr_archive = c.run("current", "archive-read", published["article_id"])
        require(curr_archive["journal_mode"] == "delete", curr_archive)
        require(
            curr_archive["ro_rows"]
            == [[published["article_id"], published["headline"]]],
            curr_archive,
        )
        require(curr_archive["live_id"] == published["article_id"], curr_archive)
        require(curr_archive["fetch_count"] == 1, curr_archive)
        require(curr_archive["has_raw_html_gzip"] is False, curr_archive)
        require(curr_archive["sentinel_present"] is False, curr_archive)

        require(
            preserved_files(c.state) == before,
            "application stores changed across upgrade and rollback",
        )

    scenario("upgrade", upgrade)
    scenario("previous-read", previous_read)
    scenario("previous-write", previous_write)
    scenario("controls-preserved", controls)
    scenario("delivery-journal-preserved", journal)
    return results, {name: check.log for name, check in checks}


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    started = datetime.now(UTC)
    source = git("rev-parse", "HEAD")
    compatibility = json.loads(
        (ROOT / "release" / "compatibility.json").read_text(encoding="utf-8")
    )
    previous = resolve_previous_version(
        compatibility,
        cli_previous=args.previous,
        env_previous=os.environ.get("ROLLBACK_PREVIOUS_VERSION"),
        head_sha=source,
    )
    tag = f"v{previous}"
    ARTIFACTS.mkdir(exist_ok=True)
    RECEIPT.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="rollback-check-") as temporary:
        base = Path(temporary)
        previous_root = base / "previous"
        previous_root.mkdir(mode=0o700)
        archive = subprocess.run(
            [
                "git",
                "-C",
                str(ROOT),
                "archive",
                tag,
                "pyproject.toml",
                "uv.lock",
                "README.md",
                "src",
            ],
            check=True,
            capture_output=True,
        )
        with tarfile.open(fileobj=BytesIO(archive.stdout)) as bundle:
            bundle.extractall(previous_root, filter="data")
        sync_env = {
            **os.environ,
            "UV_PROJECT_ENVIRONMENT": str(previous_root / ".venv"),
        }
        subprocess.run(
            [
                "uv",
                "sync",
                "--locked",
                "--no-dev",
                "--extra",
                "local",
                "--python",
                sys.executable,
                "--quiet",
            ],
            cwd=previous_root,
            env=sync_env,
            check=True,
        )
        previous_py = previous_root / ".venv" / "bin" / "python"
        os.chmod(base, 0o700)
        results, log = scenarios(
            previous_root, previous_py, base, previous_version=previous
        )
    EVIDENCE.parent.mkdir(exist_ok=True)
    EVIDENCE.write_text(
        json.dumps(
            {"previous_tag": tag, "source_sha": source, "scenarios": log}, indent=1
        )
        + "\n"
    )
    passed = all(value == "passed" for value in results.values())
    receipt = {
        "schema": 1,
        "source_sha": source,
        "previous_version": previous,
        "status": "passed" if passed else "failed",
        "scenarios": results,
        "started_at": started.isoformat(),
        "finished_at": datetime.now(UTC).isoformat(),
        "artifacts": [
            {
                "path": str(EVIDENCE.relative_to(ROOT)),
                "sha256": hashlib.sha256(EVIDENCE.read_bytes()).hexdigest(),
            }
        ],
    }
    RECEIPT.write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n")
    print(json.dumps(results, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
