from __future__ import annotations

import gzip
import hashlib
import sqlite3
import stat
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from newsclip.archive import _SCHEMA_V1, SCHEMA_VERSION, ArchiveStore
from newsclip.errors import PersistenceError
from newsclip.extraction import TrafilaturaExtractor
from newsclip.models import (
    AccessState,
    ArchiveIntegrityStatus,
    Article,
    ArticleAssessment,
    ExtractedArticle,
    RawFetch,
    SessionArtifact,
)
from newsclip.provider_config import load_provider_spec
from newsclip.providers import FTProvider, ProviderRegistry
from newsclip.service import build_article

NOW = datetime(2026, 7, 17, tzinfo=UTC)
ARTICLE_ID = "11111111-1111-4111-8111-111111111111"
ARTICLE_URL = f"https://www.ft.com/content/{ARTICLE_ID}"
FIXTURES = Path(__file__).parent / "fixtures" / "ft"
INVALID_DEFLATE_GZIP = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xffinvalid-deflate"


def _raw(
    fixture: str = "full.html",
    *,
    final_url: str = ARTICLE_URL,
    status: int = 200,
    retry_after: float | None = None,
    retrieved_at: datetime = NOW,
) -> RawFetch:
    return RawFetch(
        requested_url=ARTICLE_URL,
        final_url=final_url,
        http_status=status,
        content_type="text/html; charset=utf-8",
        retry_after=retry_after,
        retrieved_at=retrieved_at,
        session_cookie_present=True,
        raw_html=(FIXTURES / fixture).read_bytes(),
    )


def _accepted(fetch: RawFetch | None = None, extractor=None):
    fetch = fetch or _raw()
    extractor = extractor or TrafilaturaExtractor()
    provider = FTProvider()
    extraction = extractor.extract(fetch)
    assessment = provider.assess(ARTICLE_URL, fetch, extraction)
    assert assessment.access_state is AccessState.FULL
    article = build_article(
        provider,
        fetch,
        extraction,
        assessment,
        extractor_name=extractor.name,
        extractor_version=extractor.version,
    )
    return article, fetch, assessment, extraction


def _store(path: Path, **kwargs) -> ArchiveStore:
    return ArchiveStore(
        path,
        registry=ProviderRegistry((FTProvider(),)),
        extractor=TrafilaturaExtractor(),
        **kwargs,
    )


def test_archive_mode_enforcement_wraps_chmod_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = _store(tmp_path / "archive.sqlite3")

    def fail_chmod(path: Path, mode: int) -> None:
        del path, mode
        raise OSError("/private/archive-sensitive-path")

    monkeypatch.setattr("newsclip.archive.os.chmod", fail_chmod)

    with pytest.raises(
        PersistenceError,
        match="archive mode enforcement failed",
    ) as captured:
        store._enforce_modes()

    assert "/private/archive-sensitive-path" not in str(captured.value)


def _copy_as_v1_archive(source: Path, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(destination) as legacy:
        legacy.executescript(_SCHEMA_V1)
        legacy.execute("ATTACH DATABASE ? AS source", (str(source),))
        legacy.execute("INSERT INTO articles SELECT * FROM source.articles ORDER BY id")
        legacy.execute(
            "INSERT INTO fetches("
            "id, provider, provider_article_id, article_id, requested_url, "
            "final_url, http_status, content_type, retrieved_at, "
            "session_cookie_present, raw_sha256, raw_html_gzip, assessment_json, "
            "first_seen_at, last_seen_at, seen_count) "
            "SELECT id, provider, provider_article_id, article_id, requested_url, "
            "final_url, http_status, content_type, retrieved_at, "
            "session_cookie_present, raw_sha256, raw_html_gzip, assessment_json, "
            "first_seen_at, last_seen_at, seen_count FROM source.fetches ORDER BY id"
        )
        legacy.execute(
            "INSERT INTO extractions SELECT * FROM source.extractions ORDER BY id"
        )
        legacy.execute(
            "INSERT INTO article_fts SELECT * FROM source.article_fts ORDER BY rowid"
        )
    return destination


def test_full_save_is_transactional_searchable_and_private(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()

    saved = store.save("ft", article, fetch, assessment, extraction)

    assert saved == article
    assert store.get(article.id) == article
    assert [item.id for item in store.search("capital")] == [article.id]
    inspection = store.inspect_schema()
    assert inspection == {
        "user_version": SCHEMA_VERSION,
        "journal_mode": "wal",
        "foreign_keys": 1,
        "counts": {
            "articles": 1,
            "fetches": 1,
            "extractions": 1,
            "extraction_assessments": 1,
            "article_fts": 1,
        },
        "directory_mode": 0o700,
        "database_mode": 0o600,
    }
    for private_path in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        if private_path.exists():
            assert stat.S_IMODE(private_path.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("fixture", "final_url", "status", "state"),
    [
        ("teaser.html", ARTICLE_URL, 200, AccessState.TEASER),
        (
            "auth.html",
            "https://accounts.ft.com/login",
            200,
            AccessState.AUTH_REQUIRED,
        ),
        ("interstitial.html", ARTICLE_URL, 200, AccessState.BLOCKED),
        ("long_nonarticle.html", ARTICLE_URL, 200, AccessState.UNKNOWN),
        ("wrong_canonical.html", ARTICLE_URL, 200, AccessState.UNKNOWN),
        ("http_error.html", ARTICLE_URL, 503, AccessState.UNKNOWN),
    ],
)
def test_nonfull_fetch_is_diagnostic_only(
    tmp_path: Path,
    fixture: str,
    final_url: str,
    status: int,
    state: AccessState,
) -> None:
    store = _store(tmp_path / fixture / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    before = store.get(article.id)

    rejected_fetch = _raw(fixture, final_url=final_url, status=status)
    rejected_extraction = TrafilaturaExtractor().extract(rejected_fetch)
    rejected_assessment = FTProvider().assess(
        ARTICLE_URL, rejected_fetch, rejected_extraction
    )
    assert rejected_assessment.access_state is state

    result = store.save(
        "ft", None, rejected_fetch, rejected_assessment, rejected_extraction
    )

    assert result is None
    assert store.get(article.id) == before
    assert [item.id for item in store.search("capital")] == [article.id]
    counts = store.inspect_schema()["counts"]
    assert counts == {
        "articles": 1,
        "fetches": 2,
        "extractions": 1,
        "extraction_assessments": 1,
        "article_fts": 1,
    }


def test_failure_before_commit_leaves_no_partial_rows(tmp_path: Path) -> None:
    def fail(point: str) -> None:
        if point == "before_commit":
            raise OSError("injected transaction fault")

    store = _store(tmp_path / "data" / "archive.sqlite3", fault_hook=fail)
    article, fetch, assessment, extraction = _accepted()

    with pytest.raises(PersistenceError, match="archive save failed"):
        store.save("ft", article, fetch, assessment, extraction)

    assert store.inspect_schema()["counts"] == {
        "articles": 0,
        "fetches": 0,
        "extractions": 0,
        "extraction_assessments": 0,
        "article_fts": 0,
    }


def test_export_failure_preserves_committed_archive_and_prior_file(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    destination = tmp_path / "export" / "article.md"
    destination.parent.mkdir()
    destination.write_text("prior complete export\n", encoding="utf-8")

    def fail(point: str) -> None:
        if point == "before_export_replace":
            raise OSError("injected export fault")

    failing_store = _store(path, fault_hook=fail)
    with pytest.raises(PersistenceError, match="Markdown export failed"):
        failing_store.export_markdown(article, destination)

    assert destination.read_text(encoding="utf-8") == "prior complete export\n"
    assert failing_store.get(article.id) == article


def test_repeated_save_is_one_fetch_and_one_extraction(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()

    first = store.save("ft", article, fetch, assessment, extraction)
    second = store.save("ft", article, fetch, assessment, extraction)

    assert first == second == store.get(article.id)
    counts = store.inspect_schema()["counts"]
    assert counts["fetches"] == 1
    assert counts["extractions"] == 1
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT seen_count FROM fetches").fetchone()[0] == 2


def test_repeated_save_accepts_equivalent_gzip_encoding(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    first = store.save("ft", article, fetch, assessment, extraction)
    alternate_gzip = gzip.compress(fetch.raw_html, mtime=1)
    assert alternate_gzip != gzip.compress(fetch.raw_html, mtime=0)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE fetches SET raw_html_gzip = ?",
            (alternate_gzip,),
        )

    repeated = store.save("ft", article, fetch, assessment, extraction)

    assert repeated == first
    assert store.current_raw_snapshots()[0][2].raw_html == fetch.raw_html
    with sqlite3.connect(path) as connection:
        row = connection.execute(
            "SELECT raw_html_gzip, seen_count FROM fetches"
        ).fetchone()
    assert row == (alternate_gzip, 2)


def test_repeated_evidence_returns_the_canonical_archived_revision(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    first = store.save("ft", article, fetch, assessment, extraction)
    later_fetch = fetch.model_copy(update={"retrieved_at": NOW + timedelta(days=1)})
    later_article, _, later_assessment, later_extraction = _accepted(later_fetch)

    repeated = store.save(
        "ft",
        later_article,
        later_fetch,
        later_assessment,
        later_extraction,
    )

    assert repeated == first == store.get(article.id)
    with sqlite3.connect(path) as connection:
        row = connection.execute(
            "SELECT retrieved_at, last_seen_at, seen_count FROM fetches"
        ).fetchone()
    assert row == (
        NOW.isoformat(),
        (NOW + timedelta(days=1)).isoformat(),
        2,
    )


def test_concurrent_save_returns_each_transactions_canonical_revision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    first_before_commit = threading.Event()
    allow_first_commit = threading.Event()
    second_finished = threading.Event()

    def fault(point: str) -> None:
        if (
            point == "before_commit"
            and threading.current_thread().name == "archive-first"
        ):
            first_before_commit.set()
            assert allow_first_commit.wait(timeout=5)

    store = _store(path, fault_hook=fault)
    first = _accepted()
    second_fetch = _raw(
        retry_after=120,
        retrieved_at=NOW + timedelta(minutes=1),
    )
    second = _accepted(second_fetch)
    original_get = store.get

    def delayed_get(article_id: str):
        if threading.current_thread().name == "archive-first":
            assert second_finished.wait(timeout=5)
        return original_get(article_id)

    monkeypatch.setattr(store, "get", delayed_get)
    results: dict[str, object] = {}
    errors: list[BaseException] = []

    def save(name: str, values) -> None:  # noqa: ANN001
        try:
            results[name] = store.save("ft", *values)
        except BaseException as error:
            errors.append(error)
        finally:
            if name == "second":
                second_finished.set()

    first_thread = threading.Thread(
        target=save,
        args=("first", first),
        name="archive-first",
    )
    second_thread = threading.Thread(
        target=save,
        args=("second", second),
        name="archive-second",
    )
    first_thread.start()
    assert first_before_commit.wait(timeout=5)
    second_thread.start()
    allow_first_commit.set()
    first_thread.join(timeout=5)
    second_thread.join(timeout=5)

    assert not first_thread.is_alive()
    assert not second_thread.is_alive()
    assert errors == []
    assert results == {
        "first": first[0],
        "second": second[0],
    }
    assert store.get(first[0].id) == second[0]


def test_same_body_with_different_transport_evidence_is_not_conflated(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    retry_fetch = _raw(retry_after=120)
    retry_article, _, retry_assessment, retry_extraction = _accepted(retry_fetch)

    saved = store.save(
        "ft",
        retry_article,
        retry_fetch,
        retry_assessment,
        retry_extraction,
    )

    assert saved == retry_article
    assert store.current_raw_snapshots()[0][2].retry_after == 120
    with sqlite3.connect(path) as connection:
        rows = connection.execute(
            "SELECT retry_after, count(*) FROM fetches GROUP BY retry_after "
            "ORDER BY retry_after"
        ).fetchall()
    assert rows == [(None, 1), (120.0, 1)]


def test_diagnostic_reassessment_cannot_replace_current_revision_assessment(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    diagnostic = assessment.model_copy(
        update={
            "access_state": AccessState.TEASER,
            "identity_match": False,
            "reason": "policy_reassessment_fixture",
        }
    )

    store.save("ft", None, fetch, diagnostic, extraction)

    snapshot = store.current_raw_snapshots()[0]
    assert snapshot[3] == assessment
    with sqlite3.connect(path) as connection:
        fetch_assessment, revision_assessment = connection.execute(
            "SELECT f.assessment_json, ea.assessment_json FROM fetches f "
            "JOIN extractions e ON e.fetch_id = f.id "
            "JOIN extraction_assessments ea ON ea.extraction_id = e.id"
        ).fetchone()
    assert "policy_reassessment_fixture" in fetch_assessment
    assert "full_article_verified" in revision_assessment


def test_save_rejects_article_that_disagrees_with_extraction(tmp_path: Path) -> None:
    store = _store(tmp_path / "data" / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    mismatched = article.model_copy(
        update={"body_markdown": "INDEX_ONLY_SENTINEL", "word_count": 1}
    )

    with pytest.raises(PersistenceError, match="assessed raw evidence"):
        store.save("ft", mismatched, fetch, assessment, extraction)

    assert store.inspect_schema()["counts"] == {
        "articles": 0,
        "fetches": 0,
        "extractions": 0,
        "extraction_assessments": 0,
        "article_fts": 0,
    }


def test_save_rejects_changed_content_under_an_existing_extraction_identity(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "data" / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    changed_extraction = ExtractedArticle(
        body_markdown=f"{extraction.body_markdown}\n\nVERSION_COLLISION_SENTINEL",
        metadata=extraction.metadata,
        word_count=extraction.word_count + 1,
    )
    changed_article = article.model_copy(
        update={
            "body_markdown": changed_extraction.body_markdown,
            "word_count": changed_extraction.word_count,
        }
    )

    with pytest.raises(PersistenceError, match="extraction identity"):
        store.save("ft", changed_article, fetch, assessment, changed_extraction)

    assert store.get(article.id) == article
    assert store.search("VERSION_COLLISION_SENTINEL") == []
    with sqlite3.connect(store.path) as connection:
        assert connection.execute("SELECT seen_count FROM fetches").fetchone()[0] == 1


def test_save_maps_nonserializable_extraction_metadata_to_persistence(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "data" / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    invalid = extraction.model_copy(
        update={"metadata": {**extraction.metadata, "bad": object()}}
    )

    with pytest.raises(PersistenceError, match="archive save failed"):
        store.save("ft", article, fetch, assessment, invalid)

    assert store.inspect_schema()["counts"]["fetches"] == 0


class OfflineOnlyFTProvider(FTProvider):
    def fetch(
        self,
        http,
        session: SessionArtifact | None,
        url: str,
    ) -> RawFetch:
        raise AssertionError("re-extraction attempted network retrieval")


class VersionedExtractor:
    name = "trafilatura"
    version = "offline-fixture-v2"

    def extract(
        self,
        fetch: RawFetch,
        *,
        scope_xpath: tuple[str, ...] | None = None,
    ):
        return TrafilaturaExtractor().extract(fetch, scope_xpath=scope_xpath)


class LegacyUtf8OnlyExtractor:
    name = "trafilatura"
    version = "legacy-utf8-only"

    def extract(
        self,
        fetch: RawFetch,
        *,
        scope_xpath: tuple[str, ...] | None = None,
    ) -> ExtractedArticle:
        legacy_fetch = fetch.model_copy(
            update={"content_type": "text/html; charset=utf-8"}
        )
        return TrafilaturaExtractor().extract(
            legacy_fetch,
            scope_xpath=scope_xpath,
        )


class ChangedOutputExtractor:
    name = "trafilatura"

    def __init__(self, extractor_version: str) -> None:
        self.version = extractor_version

    def extract(
        self,
        fetch: RawFetch,
        *,
        scope_xpath: tuple[str, ...] | None = None,
    ) -> ExtractedArticle:
        extraction = TrafilaturaExtractor().extract(fetch, scope_xpath=scope_xpath)
        body_markdown = f"{extraction.body_markdown}\n\nVERSIONED_OUTPUT_SENTINEL"
        return extraction.model_copy(
            update={
                "body_markdown": body_markdown,
                "word_count": len(body_markdown.split()),
            }
        )


class ChangedAssessmentProvider(OfflineOnlyFTProvider):
    def __init__(self, policy_version: str) -> None:
        super().__init__()
        self.assessment_policy_version = policy_version
        self.extraction_scope: tuple[str, ...] | None = None

    def assess(
        self,
        requested_url: str,
        fetch: RawFetch,
        extraction: ExtractedArticle,
    ) -> ArticleAssessment:
        assessment = super().assess(requested_url, fetch, extraction)
        return assessment.model_copy(
            update={
                "structural_signals": assessment.structural_signals
                + ("changed_engine_semantics",)
            }
        )


def test_extractor_identity_owns_newsclip_and_dependency_revisions() -> None:
    assert TrafilaturaExtractor().version.startswith("newsclip-r4+trafilatura-")


def test_reextract_requires_version_bump_for_changed_output(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    initial_store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    initial_store.save("ft", article, fetch, assessment, extraction)

    same_identity_store = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=ChangedOutputExtractor(TrafilaturaExtractor().version),
    )
    with pytest.raises(PersistenceError, match="extraction identity"):
        same_identity_store.reextract(article.id)
    assert same_identity_store.get(article.id) == article

    bumped_version = f"{TrafilaturaExtractor().version}.fixture-v2"
    bumped_identity_store = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=ChangedOutputExtractor(bumped_version),
    )
    reextracted = bumped_identity_store.reextract(article.id)

    assert reextracted.extraction.extractor_version == bumped_version
    assert reextracted.body_markdown.endswith("VERSIONED_OUTPUT_SENTINEL")
    assert bumped_identity_store.get(article.id) == reextracted
    assert bumped_identity_store.inspect_schema()["counts"]["extractions"] == 2


def test_reextract_requires_policy_bump_for_changed_assessment(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    initial_store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    initial_store.save("ft", article, fetch, assessment, extraction)

    same_identity_store = ArchiveStore(
        path,
        registry=ProviderRegistry(
            (ChangedAssessmentProvider(article.extraction.policy_version),)
        ),
        extractor=TrafilaturaExtractor(),
    )
    with pytest.raises(PersistenceError, match="different assessment"):
        same_identity_store.reextract(article.id)
    assert same_identity_store.get(article.id) == article

    bumped_policy_version = load_provider_spec("ft").assessment_policy_version(
        "configured-r3"
    )
    bumped_identity_store = ArchiveStore(
        path,
        registry=ProviderRegistry((ChangedAssessmentProvider(bumped_policy_version),)),
        extractor=TrafilaturaExtractor(),
    )
    reextracted = bumped_identity_store.reextract(article.id)

    assert reextracted.extraction.policy_version == bumped_policy_version
    assert bumped_identity_store.get(article.id) == reextracted
    assert bumped_identity_store.inspect_schema()["counts"]["extractions"] == 2


def test_reextract_uses_archived_raw_without_provider_fetch(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    initial_store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    initial_store.save("ft", article, fetch, assessment, extraction)
    offline_store = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=VersionedExtractor(),
    )

    reextracted = offline_store.reextract(article.id)

    assert reextracted.extraction.extractor_version == "offline-fixture-v2"
    assert reextracted.extraction.raw_sha256 == article.extraction.raw_sha256
    assert offline_store.inspect_schema()["counts"]["extractions"] == 2


def test_reextract_decodes_archived_meta_declared_charset(tmp_path: Path) -> None:
    source = (
        (FIXTURES / "full.html")
        .read_text()
        .replace(
            "<head>",
            '<head><meta charset="windows-1252">',
        )
    )
    source = source.replace(
        "Generated fixture prose",
        "Café’s résumé explains euro-area markets – generated fixture prose",
    )
    fetch = _raw().model_copy(
        update={
            "content_type": "text/html",
            "raw_html": source.encode("windows-1252"),
        }
    )
    initial_store = ArchiveStore(
        tmp_path / "data" / "archive.sqlite3",
        registry=ProviderRegistry((FTProvider(),)),
        extractor=LegacyUtf8OnlyExtractor(),
    )
    article, _, assessment, extraction = _accepted(
        fetch,
        extractor=LegacyUtf8OnlyExtractor(),
    )
    initial_store.save("ft", article, fetch, assessment, extraction)
    assert "\ufffd" in article.body_markdown
    offline_store = ArchiveStore(
        initial_store.path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=TrafilaturaExtractor(),
    )

    reextracted = offline_store.reextract(article.id)

    assert "Café’s résumé" in reextracted.body_markdown
    assert "\ufffd" not in reextracted.body_markdown
    assert offline_store.inspect_schema()["counts"]["extractions"] == 2


def test_reextract_does_not_replace_a_concurrently_promoted_revision(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    initial_store = _store(path)
    initial = _accepted()
    initial_store.save("ft", *initial)
    concurrent_fetch = _raw(
        retry_after=120,
        retrieved_at=NOW + timedelta(minutes=1),
    )
    concurrent = _accepted(concurrent_fetch)

    class RacingExtractor(VersionedExtractor):
        def extract(
            self,
            fetch: RawFetch,
            *,
            scope_xpath: tuple[str, ...] | None = None,
        ) -> ExtractedArticle:
            initial_store.save("ft", *concurrent)
            return super().extract(fetch, scope_xpath=scope_xpath)

    reextracting_store = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=RacingExtractor(),
    )

    with pytest.raises(PersistenceError, match="changed during re-extraction"):
        reextracting_store.reextract(initial[0].id)

    assert reextracting_store.get(initial[0].id) == concurrent[0]
    assert reextracting_store.inspect_schema()["counts"]["extractions"] == 2


def test_fts_rebuild_reproduces_search_results(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    before = [item.public_dict() for item in store.search("capital plans")]

    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM article_fts")
    assert store.search("capital plans") == []

    store.rebuild_fts()

    assert [item.public_dict() for item in store.search("capital plans")] == before


def test_integrity_check_detects_logically_corrupt_full_text_index(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    store.save("ft", *_accepted())
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM article_fts")

    result = store.integrity_check()

    assert result.ok is False
    assert result.integrity is ArchiveIntegrityStatus.FAILED
    assert result.foreign_key_violations == 0


def test_newer_schema_is_rejected_without_database_content_change(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "future.sqlite3"
    path.parent.mkdir()
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE future_marker(value TEXT)")
        connection.execute("INSERT INTO future_marker VALUES ('preserve')")
        connection.execute("PRAGMA user_version=99")
    before = hashlib.sha256(path.read_bytes()).hexdigest()

    with pytest.raises(PersistenceError, match="newer than supported"):
        ArchiveStore(path)

    after = hashlib.sha256(path.read_bytes()).hexdigest()
    assert after == before
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT value FROM future_marker").fetchone() == (
            "preserve",
        )


def test_v1_archive_migrates_without_losing_canonical_data(tmp_path: Path) -> None:
    current_path = tmp_path / "current" / "archive.sqlite3"
    current = _store(current_path)
    article, fetch, assessment, extraction = _accepted()
    current.save("ft", article, fetch, assessment, extraction)
    legacy_path = _copy_as_v1_archive(
        current_path, tmp_path / "legacy" / "archive.sqlite3"
    )

    migrated = _store(legacy_path)

    assert migrated.get(article.id) == article
    assert migrated.search("capital") == [article]
    assert migrated.integrity_check().public_dict() == {
        "ok": True,
        "integrity": "ok",
        "foreign_key_violations": 0,
        "user_version": SCHEMA_VERSION,
    }
    with sqlite3.connect(legacy_path) as connection:
        row = connection.execute(
            "SELECT retry_after, length(evidence_sha256) FROM fetches"
        ).fetchone()
    assert row == (None, 64)
    assert migrated.current_raw_snapshots()[0][3] == assessment


def test_fts_and_provider_filters_treat_input_as_data(tmp_path: Path) -> None:
    store = _store(tmp_path / "data" / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    assert store.search('capital" OR headline:*') == []
    assert store.search("capital", provider="ft' OR 1=1 --") == []
    assert store.get(article.id) == article


def test_logically_corrupt_article_is_a_typed_persistence_failure(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE articles SET authors_json = ? WHERE id = ?",
            ("not-json", article.id),
        )

    with pytest.raises(PersistenceError, match="article is corrupt"):
        store.get(article.id)


def test_raw_evidence_reads_reject_hash_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE fetches SET raw_html_gzip = ?",
            (gzip.compress(b"different valid gzip content", mtime=0),),
        )

    with pytest.raises(PersistenceError, match="raw fetch"):
        store.current_raw_snapshots()
    with pytest.raises(PersistenceError, match="raw fetch"):
        store.reextract(article.id)


def test_raw_evidence_reads_reject_invalid_deflate_as_persistence_failure(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE fetches SET raw_html_gzip = ?",
            (INVALID_DEFLATE_GZIP,),
        )

    with pytest.raises(PersistenceError, match="raw fetch"):
        store.current_raw_snapshots()
    with pytest.raises(PersistenceError, match="raw fetch"):
        store.reextract(article.id)


def test_raw_evidence_reads_reject_transport_identity_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE fetches SET final_url = ?", ("https://example.com",))

    with pytest.raises(PersistenceError, match="fetch evidence"):
        store.current_raw_snapshots()


def test_successful_export_is_atomic_and_private(tmp_path: Path) -> None:
    store = _store(tmp_path / "data" / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    destination = store.export_markdown(article, tmp_path / "export" / "article.md")

    assert destination.read_text(encoding="utf-8") == f"{article.body_markdown}\n"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert not [
        path
        for path in destination.parent.iterdir()
        if path.name.startswith(f".{destination.name}.")
    ]


@pytest.mark.parametrize("operation", ["backup", "export"])
@pytest.mark.parametrize("suffix", ["", "-wal", "-shm"])
def test_outbound_writes_reject_archive_owned_destinations(
    tmp_path: Path,
    operation: str,
    suffix: str,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    owned_paths = (path, Path(f"{path}-wal"), Path(f"{path}-shm"))
    before = {
        candidate: candidate.read_bytes() if candidate.exists() else None
        for candidate in owned_paths
    }
    destination = Path(f"{path}{suffix}")

    with pytest.raises(PersistenceError, match="differ from archive storage"):
        if operation == "backup":
            store.backup(destination)
        else:
            store.export_markdown(article, destination)

    after = {
        candidate: candidate.read_bytes() if candidate.exists() else None
        for candidate in owned_paths
    }
    assert after == before
    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


@pytest.mark.parametrize("operation", ["backup", "export"])
def test_outbound_writes_reject_symlink_alias_of_archive(
    tmp_path: Path,
    operation: str,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    alias = tmp_path / "archive-alias"
    alias.symlink_to(path)
    before = path.read_bytes()

    with pytest.raises(PersistenceError, match="differ from archive storage"):
        if operation == "backup":
            store.backup(alias)
        else:
            store.export_markdown(article, alias)

    assert path.read_bytes() == before
    assert alias.is_symlink()
    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


@pytest.mark.parametrize("operation", ["backup", "export"])
@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
def test_outbound_writes_reject_sidecars_of_symlinked_archive_path(
    tmp_path: Path,
    operation: str,
    suffix: str,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    initial_store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    initial_store.save("ft", article, fetch, assessment, extraction)
    alias = tmp_path / "archive-alias.sqlite3"
    alias.symlink_to(path)
    store = _store(alias)

    with pytest.raises(PersistenceError, match="differ from archive storage"):
        if operation == "backup":
            store.backup(Path(f"{alias}{suffix}"))
        else:
            store.export_markdown(article, Path(f"{alias}{suffix}"))

    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


@pytest.mark.parametrize("operation", ["backup", "export"])
def test_outbound_writes_map_symlink_loop_to_persistence_error(
    tmp_path: Path,
    operation: str,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    loop = tmp_path / "loop"
    loop.symlink_to(loop, target_is_directory=True)

    with pytest.raises(PersistenceError, match="destination is invalid"):
        if operation == "backup":
            store.backup(loop / "archive.sqlite3")
        else:
            store.export_markdown(article, loop / "article.md")

    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


def test_backup_and_export_map_unusable_destination_to_persistence(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "data" / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    blocked_parent = tmp_path / "not-a-directory"
    blocked_parent.write_text("fixture", encoding="utf-8")

    with pytest.raises(PersistenceError, match="archive backup failed"):
        store.backup(blocked_parent / "archive.sqlite3")
    with pytest.raises(PersistenceError, match="Markdown export failed"):
        store.export_markdown(article, blocked_parent / "article.md")


def test_backup_mutate_restore_recovers_revisions_and_fts(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    offline_store = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=VersionedExtractor(),
    )
    current = offline_store.reextract(article.id)
    before_counts = offline_store.inspect_schema()["counts"]
    before_results = [item.public_dict() for item in offline_store.search("capital")]
    backup_path = offline_store.backup(tmp_path / "backup" / "archive.sqlite3")

    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE articles SET current_extraction_id = NULL")
        connection.execute("DELETE FROM article_fts")
        connection.execute("DELETE FROM extractions")
        connection.execute("DELETE FROM fetches")
        connection.execute("DELETE FROM articles")
    assert offline_store.search("capital") == []

    offline_store.restore(backup_path)

    assert offline_store.integrity_check().public_dict() == {
        "ok": True,
        "integrity": "ok",
        "foreign_key_violations": 0,
        "user_version": SCHEMA_VERSION,
    }
    assert offline_store.inspect_schema()["counts"] == before_counts
    assert [
        item.public_dict() for item in offline_store.search("capital")
    ] == before_results
    assert offline_store.get(article.id) == current


def test_restore_migrates_a_v1_backup_before_replacing_the_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    legacy = _copy_as_v1_archive(path, tmp_path / "backup" / "archive-v1.sqlite3")
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM article_fts")
        connection.execute("DELETE FROM extractions")
        connection.execute("DELETE FROM fetches")
        connection.execute("DELETE FROM articles")

    store.restore(legacy)

    assert store.get(article.id) == article
    assert store.search("capital") == [article]
    assert store.integrity_check().user_version == SCHEMA_VERSION
    assert store.inspect_schema()["journal_mode"] == "wal"


def test_invalid_restore_source_does_not_replace_archive(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    invalid = tmp_path / "invalid.sqlite3"
    with sqlite3.connect(invalid) as connection:
        connection.execute("CREATE TABLE unrelated(value TEXT)")

    with pytest.raises(PersistenceError, match="valid archive backup"):
        store.restore(invalid)

    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


def test_restore_rejects_same_named_incompatible_schema_without_replacing_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    invalid = tmp_path / "same-names.sqlite3"
    with sqlite3.connect(invalid) as connection:
        for table in ("articles", "fetches", "extractions", "article_fts"):
            connection.execute(f"CREATE TABLE {table}(unrelated TEXT)")
        connection.execute("PRAGMA user_version=1")

    with pytest.raises(PersistenceError, match="schema"):
        store.restore(invalid)

    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


def test_restore_rejects_foreign_key_violations_before_replacing_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    invalid = store.backup(tmp_path / "foreign-key-invalid.sqlite3")
    with sqlite3.connect(invalid) as connection:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute(
            "INSERT INTO fetches("
            "provider, provider_article_id, article_id, requested_url, final_url, "
            "http_status, content_type, retry_after, retrieved_at, "
            "session_cookie_present, raw_sha256, evidence_sha256, raw_html_gzip, "
            "assessment_json, first_seen_at, last_seen_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "ft",
                "missing",
                "ft:missing",
                "https://www.ft.com/content/00000000-0000-4000-8000-000000000000",
                "https://www.ft.com/content/00000000-0000-4000-8000-000000000000",
                200,
                "text/html",
                None,
                NOW.isoformat(),
                1,
                "0" * 64,
                "1" * 64,
                b"not-used",
                "{}",
                NOW.isoformat(),
                NOW.isoformat(),
            ),
        )

    with pytest.raises(PersistenceError, match="valid archive backup"):
        store.restore(invalid)

    assert store.get(article.id) == article
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT count(*) FROM fetches").fetchone()[0] == 1


def test_restore_rejects_logically_corrupt_rows_without_replacing_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    invalid = store.backup(tmp_path / "logically-invalid.sqlite3")
    with sqlite3.connect(invalid) as connection:
        connection.execute(
            "UPDATE articles SET authors_json = ? WHERE id = ?",
            ("not-json", article.id),
        )

    with pytest.raises(PersistenceError, match="valid archive backup"):
        store.restore(invalid)

    assert store.get(article.id) == article


def test_restore_rejects_invalid_deflate_without_replacing_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    invalid = store.backup(tmp_path / "invalid-deflate.sqlite3")
    with sqlite3.connect(invalid) as connection:
        connection.execute(
            "UPDATE fetches SET raw_html_gzip = ?",
            (INVALID_DEFLATE_GZIP,),
        )

    with pytest.raises(PersistenceError, match="valid archive backup"):
        store.restore(invalid)

    assert store.get(article.id) == article
    assert store.integrity_check().ok is True


def test_restore_rejects_missing_revision_assessment_without_replacing_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    invalid = store.backup(tmp_path / "missing-assessment.sqlite3")
    with sqlite3.connect(invalid) as connection:
        connection.execute("DELETE FROM extraction_assessments")

    with pytest.raises(PersistenceError, match="valid archive backup"):
        store.restore(invalid)

    assert store.get(article.id) == article


def test_restore_rejects_cross_linked_revisions_without_replacing_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    second_provider_id = "22222222-2222-4222-8222-222222222222"
    second_url = f"https://www.ft.com/content/{second_provider_id}"
    second_fetch = RawFetch.model_validate(
        {
            **fetch.model_dump(mode="python"),
            "requested_url": second_url,
            "final_url": second_url,
        }
    )
    second_assessment = type(assessment).model_validate(
        {
            **assessment.model_dump(mode="python"),
            "provider_article_id": second_provider_id,
            "canonical_url": second_url,
        }
    )
    second_article = build_article(
        FTProvider(),
        second_fetch,
        extraction,
        second_assessment,
        extractor_name="fixture",
        extractor_version="1",
    )
    store.save(
        "ft",
        second_article,
        second_fetch,
        second_assessment,
        extraction,
    )
    invalid = store.backup(tmp_path / "cross-linked.sqlite3")
    with sqlite3.connect(invalid) as connection:
        connection.execute(
            "UPDATE extractions SET article_id = ? WHERE article_id = ?",
            (article.id, second_article.id),
        )

    with pytest.raises(PersistenceError, match="valid archive backup"):
        store.restore(invalid)

    assert store.get(article.id) == article
    assert store.get(second_article.id) == second_article


def test_restore_accepts_backup_paths_with_uri_characters(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    backup = store.backup(tmp_path / "backup?version=1#safe.sqlite3")
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM article_fts")
        connection.execute("DELETE FROM extractions")
        connection.execute("DELETE FROM fetches")
        connection.execute("DELETE FROM articles")

    store.restore(backup)

    assert store.get(article.id) == article


def test_serving_transport_round_trips_and_enters_fetch_identity(
    tmp_path: Path,
) -> None:
    """R8 provenance: the archive records which transport served the bytes."""

    store = _store(tmp_path / "archive.sqlite3")
    curl_fetch = _raw().model_copy(update={"serving_transport": "safari2601"})
    article, _fetch, assessment, extraction = _accepted(curl_fetch)

    store.save("ft", article, curl_fetch, assessment, extraction)

    snapshots = store.current_raw_snapshots()
    assert [snapshot[2].serving_transport for snapshot in snapshots] == ["safari2601"]

    # The same bytes served by another transport are different evidence, so
    # they land as their own row rather than bumping the first one's count.
    browser_fetch = curl_fetch.model_copy(update={"serving_transport": "browser"})
    store.save("ft", article, browser_fetch, assessment, extraction)

    assert store.inspect_schema()["counts"]["fetches"] == 2
    assert store.integrity_check().ok is True


def test_rows_stored_before_provenance_keep_validating(tmp_path: Path) -> None:
    """A pre-v3 row's evidence hash must not be retroactively reinterpreted."""

    store = _store(tmp_path / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    assert fetch.serving_transport is None

    store.save("ft", article, fetch, assessment, extraction)

    # Reading, re-extracting, and integrity all accept the unknown transport.
    assert store.current_raw_snapshots()[0][2].serving_transport is None
    assert store.integrity_check().ok is True
    assert store.reextract(article.id) == article


def test_v2_archive_gains_the_transport_column_without_touching_rows(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "archive.sqlite3")
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    del store

    path = tmp_path / "archive.sqlite3"
    with sqlite3.connect(path) as connection:
        before = connection.execute(
            "SELECT evidence_sha256 FROM fetches ORDER BY id"
        ).fetchall()
        connection.execute("ALTER TABLE fetches DROP COLUMN serving_transport")
        connection.execute("PRAGMA user_version=2")

    migrated = _store(path)

    assert migrated.inspect_schema()["user_version"] == SCHEMA_VERSION
    with sqlite3.connect(path) as connection:
        after = connection.execute(
            "SELECT evidence_sha256, serving_transport FROM fetches ORDER BY id"
        ).fetchall()
    assert [(row[0],) for row in after] == before
    assert all(row[1] is None for row in after)
    assert migrated.integrity_check().ok is True
    assert migrated.get(article.id) == article


def test_restore_migrates_a_v2_backup_before_replacing_the_archive(
    tmp_path: Path,
) -> None:
    """A backup taken before the transport column still restores (R8)."""

    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    legacy = tmp_path / "backup" / "archive-v2.sqlite3"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    store.backup(legacy)
    with sqlite3.connect(legacy) as connection:
        connection.execute("ALTER TABLE fetches DROP COLUMN serving_transport")
        connection.execute("PRAGMA user_version=2")
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM article_fts")
        connection.execute("DELETE FROM extraction_assessments")
        connection.execute("DELETE FROM extractions")
        connection.execute("DELETE FROM fetches")
        connection.execute("DELETE FROM articles")

    store.restore(legacy)

    assert store.get(article.id) == article
    assert store.integrity_check().user_version == SCHEMA_VERSION
    assert store.current_raw_snapshots()[0][2].serving_transport is None


def _saved_with_second_revision(path: Path) -> Article:
    """An archive whose current extraction id is not the first row id."""

    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    reextracting = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=ChangedOutputExtractor(
            f"{TrafilaturaExtractor().version}.fixture-v2"
        ),
    )
    return reextracting.reextract(article.id)


def _fts_rows(path: Path) -> list[tuple[int, str]]:
    with sqlite3.connect(path) as connection:
        return connection.execute(
            "SELECT rowid, article_id FROM article_fts ORDER BY rowid"
        ).fetchall()


def test_fts_rows_are_keyed_and_replaced_by_current_extraction_id(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    article = _saved_with_second_revision(path)

    with sqlite3.connect(path) as connection:
        current = connection.execute(
            "SELECT current_extraction_id FROM articles WHERE id = ?", (article.id,)
        ).fetchone()[0]
    # The first revision's row was deleted by rowid, not left behind.
    assert current == 2
    assert _fts_rows(path) == [(2, article.id)]
    assert _store(path).search("VERSIONED_OUTPUT_SENTINEL") == [article]
    assert _store(path).integrity_check().ok is True


def test_fts_delete_is_a_rowid_lookup_not_an_index_scan(tmp_path: Path) -> None:
    from newsclip.archive import _FTS_DELETE_SQL

    path = tmp_path / "data" / "archive.sqlite3"
    _store(path)
    with sqlite3.connect(path) as connection:
        plan = connection.execute(
            f"EXPLAIN QUERY PLAN {_FTS_DELETE_SQL}", (1,)
        ).fetchall()
        legacy = connection.execute(
            "EXPLAIN QUERY PLAN DELETE FROM article_fts WHERE article_id = ?", ("x",)
        ).fetchall()
    # FTS5 reports a rowid-equality plan as "INDEX 0:=" and a full scan of
    # every row (the v3 UNINDEXED article_id delete) as a bare "INDEX 0:".
    assert [row[3] for row in plan] == ["SCAN article_fts VIRTUAL TABLE INDEX 0:="]
    assert [row[3] for row in legacy] == ["SCAN article_fts VIRTUAL TABLE INDEX 0:"]


def _downgrade_to_v3(path: Path) -> None:
    """Reproduce a v3 archive: identical tables, FTS rows keyed arbitrarily."""

    with sqlite3.connect(path) as connection:
        rows = connection.execute(
            "SELECT article_id, headline, body_markdown FROM article_fts"
        ).fetchall()
        connection.execute("DELETE FROM article_fts")
        connection.executemany(
            "INSERT INTO article_fts(rowid, article_id, headline, body_markdown) "
            "VALUES (?, ?, ?, ?)",
            [(100 + index, *row) for index, row in enumerate(rows)],
        )
        connection.execute("PRAGMA user_version=3")


def test_v3_archive_migrates_to_rowid_keyed_fts_with_data(tmp_path: Path) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    article = _saved_with_second_revision(path)
    before_counts = _store(path).inspect_schema()["counts"]
    _downgrade_to_v3(path)
    assert _fts_rows(path) == [(100, article.id)]

    migrated = _store(path)

    assert migrated.inspect_schema()["user_version"] == SCHEMA_VERSION == 4
    assert migrated.inspect_schema()["counts"] == before_counts
    assert _fts_rows(path) == [(2, article.id)]
    assert migrated.search("VERSIONED_OUTPUT_SENTINEL") == [article]
    assert migrated.get(article.id) == article
    assert migrated.integrity_check().ok is True
    # A later save replaces the migrated row instead of adding a second one.
    migrated.save("ft", *_accepted())
    assert len(_fts_rows(path)) == 1


def test_integrity_check_rejects_fts_rows_keyed_by_anything_else(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    _saved_with_second_revision(path)
    store = _store(path)
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE article_fts SET rowid = 7")

    assert store.integrity_check().ok is False


def test_restore_migrates_a_v3_backup_before_replacing_the_archive(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    article = _saved_with_second_revision(path)
    store = _store(path)
    legacy = tmp_path / "backup" / "archive-v3.sqlite3"
    store.backup(legacy)
    _downgrade_to_v3(legacy)
    with sqlite3.connect(path) as connection:
        connection.execute("DELETE FROM article_fts")

    store.restore(legacy)

    assert store.integrity_check().user_version == SCHEMA_VERSION
    assert _fts_rows(path) == [(2, article.id)]
    assert store.search("VERSIONED_OUTPUT_SENTINEL") == [article]


def test_restore_recovers_physically_corrupted_archive_and_stale_wal(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    backup = tmp_path / "backup" / "archive.sqlite3"
    store.backup(backup)

    # Corrupt the live database file and plant stale garbage WAL/SHM sidecars.
    path.write_bytes(b"not a sqlite database at all" * 64)
    Path(f"{path}-wal").write_bytes(b"corrupt wal sidecar")
    Path(f"{path}-shm").write_bytes(b"corrupt shm sidecar")

    # 1) Restoring via an existing ArchiveStore instance must succeed.
    store.restore(backup)
    assert store.integrity_check().ok is True
    assert store.get(article.id) == article

    # 2) Restoring via ArchiveStore.restore_file() when the file is corrupted
    # before opening must also succeed without failing in _initialize().
    path.write_bytes(b"\x00\xffcorrupt-archive-bytes" * 64)
    Path(f"{path}-wal").write_bytes(b"corrupt wal sidecar 2")
    Path(f"{path}-shm").write_bytes(b"corrupt shm sidecar 2")

    integrity = ArchiveStore.restore_file(path, backup)
    assert integrity.ok is True
    assert _store(path).get(article.id) == article


def test_reextract_preserves_fetch_seen_count_and_last_seen_at(
    tmp_path: Path,
) -> None:
    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    t1 = NOW
    t2 = NOW + timedelta(hours=2)
    t0 = NOW - timedelta(hours=1)

    article, fetch_t1, assessment, extraction = _accepted(_raw(retrieved_at=t1))
    store.save("ft", article, fetch_t1, assessment, extraction)
    # Re-observe the same fetch later: seen_count -> 2, last_seen_at -> t2.
    article_t2, fetch_t2, assessment_t2, extraction_t2 = _accepted(
        _raw(retrieved_at=t2)
    )
    store.save("ft", article_t2, fetch_t2, assessment_t2, extraction_t2)
    # An older observation must not rewind last_seen_at.
    article_t0, fetch_t0, assessment_t0, extraction_t0 = _accepted(
        _raw(retrieved_at=t0)
    )
    store.save("ft", article_t0, fetch_t0, assessment_t0, extraction_t0)

    with sqlite3.connect(path) as connection:
        before_seen_count, before_last_seen = connection.execute(
            "SELECT seen_count, last_seen_at FROM fetches"
        ).fetchone()
    assert before_seen_count == 3
    assert before_last_seen == t2.isoformat()

    reextracting = ArchiveStore(
        path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=ChangedOutputExtractor(
            f"{TrafilaturaExtractor().version}.fixture-v2"
        ),
    )
    reextracting.reextract(article.id)

    with sqlite3.connect(path) as connection:
        after_seen_count, after_last_seen = connection.execute(
            "SELECT seen_count, last_seen_at FROM fetches"
        ).fetchone()
    assert after_seen_count == before_seen_count
    assert after_last_seen == before_last_seen


def test_fts_query_normalizes_nfd_decomposed_unicode(tmp_path: Path) -> None:
    import unicodedata

    from newsclip.archive import _fts_query

    nfd_query = unicodedata.normalize("NFD", "café résumé")
    assert _fts_query(nfd_query) == '"café" AND "résumé"'

    path = tmp_path / "data" / "archive.sqlite3"
    store = _store(path)
    base_fetch = _raw()
    unicode_html = base_fetch.raw_html.replace(
        b"</p>", b" caf\xc3\xa9 r\xc3\xa9sum\xc3\xa9.</p>", 1
    )
    unicode_fetch = base_fetch.model_copy(update={"raw_html": unicode_html})
    article, fetch, assessment, extraction = _accepted(unicode_fetch)
    store.save("ft", article, fetch, assessment, extraction)
    assert store.search(nfd_query) == [article]


def test_readonly_snapshot_publishes_delete_mode_group_readable_copy(
    tmp_path: Path,
) -> None:
    import os

    live_path = tmp_path / "live" / "archive.sqlite3"
    ro_dir = tmp_path / "shared-ro"
    ro_path = ro_dir / "archive.sqlite3"

    # Reject pointing the readonly export at the live archive itself.
    with pytest.raises(PersistenceError, match="readonly export"):
        _store(live_path, readonly_export_path=live_path)

    # Reject symlinks at destination.
    ro_dir.mkdir(mode=0o750)
    decoy = tmp_path / "decoy.sqlite3"
    decoy.write_bytes(b"")
    ro_path.symlink_to(decoy)
    with pytest.raises(PersistenceError, match="symlink"):
        _store(live_path, readonly_export_path=ro_path)
    ro_path.unlink()

    store = _store(live_path, readonly_export_path=ro_path)
    assert ro_path.is_file()
    assert stat.S_IMODE(ro_dir.stat().st_mode) == 0o750
    assert stat.S_IMODE(ro_path.stat().st_mode) == 0o640
    assert not Path(f"{ro_path}-wal").exists()
    assert not Path(f"{ro_path}-shm").exists()

    # Save an article and verify snapshot updates and opens on a 0555/0444 mount.
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)
    assert stat.S_IMODE(ro_path.stat().st_mode) == 0o640

    os.chmod(ro_path, 0o444)
    os.chmod(ro_dir, 0o555)
    try:
        conn = sqlite3.connect(ro_path.as_uri() + "?mode=ro", uri=True)
        try:
            conn.execute("PRAGMA query_only=ON")
            assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
            rows = conn.execute("SELECT id, headline FROM articles").fetchall()
            assert rows == [(article.id, article.headline)]
        finally:
            conn.close()
    finally:
        os.chmod(ro_dir, 0o750)
        os.chmod(ro_path, 0o640)


def test_readonly_snapshot_exports_accepted_only_without_rejected_raw_html(
    tmp_path: Path,
) -> None:
    import os

    live_path = tmp_path / "live" / "archive.sqlite3"
    ro_dir = tmp_path / "shared-ro"
    ro_path = ro_dir / "archive.sqlite3"
    store = _store(live_path, readonly_export_path=ro_path)

    # 1) Save an accepted FULL article.
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    # 2) Save a rejected paywall/auth fetch containing a sensitive marker.
    sensitive_marker = b"SENSITIVE_REJECTED_AUTH_WALL_MARKER_9f8a7b6c"
    rejected_url = "https://www.ft.com/content/22222222-2222-4222-8222-222222222222"
    rejected_html = (
        b"<html><body><h1>Sign in to continue</h1><p>"
        + sensitive_marker
        + b"</p></body></html>"
    )
    rejected_fetch = RawFetch(
        requested_url=rejected_url,
        final_url=rejected_url,
        http_status=403,
        content_type="text/html; charset=utf-8",
        retrieved_at=NOW + timedelta(minutes=5),
        session_cookie_present=False,
        raw_html=rejected_html,
    )
    rejected_extraction = ExtractedArticle(
        body_markdown="Sign in to continue",
        metadata={},
        word_count=4,
    )
    rejected_assessment = assessment.model_copy(
        update={
            "provider_article_id": "22222222-2222-4222-8222-222222222222",
            "canonical_url": None,
            "access_state": AccessState.AUTH_REQUIRED,
            "identity_match": False,
            "session_cookie_present": False,
            "reason": "auth_required_test_fixture",
        }
    )
    assert (
        store.save("ft", None, rejected_fetch, rejected_assessment, rejected_extraction)
        is None
    )

    # Live archive retains both fetches as private evidence.
    with sqlite3.connect(live_path) as live_conn:
        assert live_conn.execute("SELECT count(*) FROM fetches").fetchone()[0] == 2

    # Explicitly publish readonly snapshot and verify DELETE-mode header.
    published = store.publish_readonly_snapshot()
    assert published == ro_path
    exported_bytes = ro_path.read_bytes()
    assert exported_bytes[18:20] == b"\x01\x01"
    assert sensitive_marker not in exported_bytes
    assert gzip.compress(rejected_html, mtime=0) not in exported_bytes
    assert not Path(f"{ro_path}-wal").exists()
    assert not Path(f"{ro_path}-shm").exists()

    # Mount read-only (0555 dir / 0444 file) and run the exact consumer queries.
    os.chmod(ro_path, 0o444)
    os.chmod(ro_dir, 0o555)
    try:
        conn = sqlite3.connect(ro_path.resolve().as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only=ON")
            assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"

            tables = {
                str(row[0])
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
                ).fetchall()
            }
            assert {"articles", "extractions", "fetches", "article_fts"}.issubset(
                tables
            )
            assert "extraction_assessments" not in tables

            fetch_columns = {
                str(row[1])
                for row in conn.execute("PRAGMA table_info(fetches)").fetchall()
            }
            assert fetch_columns == {
                "id",
                "provider",
                "provider_article_id",
                "article_id",
                "final_url",
                "retrieved_at",
            }
            assert "raw_html_gzip" not in fetch_columns
            assert "requested_url" not in fetch_columns
            assert "assessment_json" not in fetch_columns
            assert "session_cookie_present" not in fetch_columns

            # Only the accepted article's fetch and extraction are exported.
            assert conn.execute("SELECT count(*) FROM fetches").fetchone()[0] == 1
            assert conn.execute("SELECT count(*) FROM extractions").fetchone()[0] == 1
            assert conn.execute("SELECT count(*) FROM articles").fetchone()[0] == 1

            # Consumer query 1: FTS5 search join.
            fts_rows = conn.execute(
                """
                SELECT
                    a.id, a.provider, a.canonical_url, a.headline,
                    a.authors_json, a.published, a.section,
                    e.word_count, e.body_markdown,
                    f.final_url, f.retrieved_at
                FROM article_fts
                JOIN articles a ON a.id = article_fts.article_id
                JOIN extractions e ON e.id = a.current_extraction_id
                JOIN fetches f ON f.id = e.fetch_id
                WHERE article_fts MATCH ?
                ORDER BY COALESCE(NULLIF(a.published, ''), f.retrieved_at) DESC, a.id
                LIMIT 10
                """,
                ('"capital"',),
            ).fetchall()
            assert [row["id"] for row in fts_rows] == [article.id]

            # Consumer query 2: lookup by article_id.
            by_id = conn.execute(
                """
                SELECT
                    a.id, a.provider, a.canonical_url, a.headline,
                    a.authors_json, a.published, a.section,
                    e.word_count, e.body_markdown,
                    f.final_url, f.retrieved_at
                FROM articles a
                JOIN extractions e ON e.id = a.current_extraction_id
                JOIN fetches f ON f.id = e.fetch_id
                WHERE a.id = ?
                """,
                (article.id,),
            ).fetchone()
            assert by_id is not None
            assert by_id["headline"] == article.headline
            assert by_id["body_markdown"] == article.body_markdown

            # Consumer query 3: lookup by canonical_url / final_url.
            by_url = conn.execute(
                """
                SELECT
                    a.id, a.provider, a.canonical_url, a.headline,
                    a.authors_json, a.published, a.section,
                    e.word_count, e.body_markdown,
                    f.final_url, f.retrieved_at
                FROM articles a
                JOIN extractions e ON e.id = a.current_extraction_id
                JOIN fetches f ON f.id = e.fetch_id
                WHERE a.canonical_url IN (?) OR f.final_url IN (?)
                """,
                (str(article.canonical_url), str(fetch.final_url)),
            ).fetchall()
            assert [row["id"] for row in by_url] == [article.id]
        finally:
            conn.close()
    finally:
        os.chmod(ro_dir, 0o750)
        os.chmod(ro_path, 0o640)


def test_backup_uses_delete_mode_and_restores_from_readonly_directory(
    tmp_path: Path,
) -> None:
    import os

    live_path = tmp_path / "live" / "archive.sqlite3"
    backup_dir = tmp_path / "readonly-backup"
    backup_path = backup_dir / "archive.sqlite3"

    store = _store(live_path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    store.backup(backup_path)
    assert backup_path.read_bytes()[18:20] == b"\x01\x01"
    assert not Path(f"{backup_path}-wal").exists()
    assert not Path(f"{backup_path}-shm").exists()

    # Corrupt live target and plant stale WAL/SHM sidecars, then restore from
    # a 0555 directory / 0444 backup file.
    live_path.write_bytes(b"corrupt-archive-payload" * 32)
    Path(f"{live_path}-wal").write_bytes(b"corrupt-wal")
    Path(f"{live_path}-shm").write_bytes(b"corrupt-shm")

    os.chmod(backup_path, 0o444)
    os.chmod(backup_dir, 0o555)
    try:
        integrity = ArchiveStore.restore_file(live_path, backup_path)
        assert integrity.ok is True
        assert _store(live_path).get(article.id) == article
    finally:
        os.chmod(backup_dir, 0o700)
        os.chmod(backup_path, 0o600)


def test_restore_file_and_cli_archive_restore_refresh_readonly_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from typer.testing import CliRunner

    from newsclip.cli import app

    data_home = tmp_path / "data-home"
    live_path = data_home / "archive.sqlite3"
    ro_path = tmp_path / "shared-ro" / "archive.sqlite3"
    backup_path = tmp_path / "backup" / "archive.sqlite3"

    # Build archive with revision 1, take a backup, then mutate to revision 2.
    store = _store(live_path, readonly_export_path=ro_path)
    article_v1, fetch_v1, assessment_v1, extraction_v1 = _accepted()
    store.save("ft", article_v1, fetch_v1, assessment_v1, extraction_v1)
    store.backup(backup_path)

    reextracting = ArchiveStore(
        live_path,
        registry=ProviderRegistry((OfflineOnlyFTProvider(),)),
        extractor=ChangedOutputExtractor(
            f"{TrafilaturaExtractor().version}.fixture-v2"
        ),
        readonly_export_path=ro_path,
    )
    current_body_sql = (
        "SELECT e.body_markdown FROM articles a "
        "JOIN extractions e ON e.id = a.current_extraction_id"
    )
    article_v2 = reextracting.reextract(article_v1.id)
    assert "VERSIONED_OUTPUT_SENTINEL" in article_v2.body_markdown
    with sqlite3.connect(ro_path) as conn:
        assert (
            "VERSIONED_OUTPUT_SENTINEL" in conn.execute(current_body_sql).fetchone()[0]
        )

    # 1) ArchiveStore.restore_file(..., readonly_export_path=ro_path) refreshes ro_path.
    integrity = ArchiveStore.restore_file(
        live_path, backup_path, readonly_export_path=ro_path
    )
    assert integrity.ok is True
    with sqlite3.connect(ro_path) as conn:
        body_after_api = conn.execute(current_body_sql).fetchone()[0]
    assert body_after_api == article_v1.body_markdown
    assert "VERSIONED_OUTPUT_SENTINEL" not in body_after_api

    # 2) Mutate back to revision 2, then run CLI `archive-restore` with shared env.
    reextracting.reextract(article_v1.id)
    with sqlite3.connect(ro_path) as conn:
        assert (
            "VERSIONED_OUTPUT_SENTINEL" in conn.execute(current_body_sql).fetchone()[0]
        )

    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(data_home))
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", "1")
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH", str(ro_path))
    result = CliRunner().invoke(app, ["archive-restore", str(backup_path), "--json"])
    assert result.exit_code == 0, result.output

    with sqlite3.connect(ro_path) as conn:
        body_after_cli = conn.execute(current_body_sql).fetchone()[0]
    assert body_after_cli == article_v1.body_markdown
    assert "VERSIONED_OUTPUT_SENTINEL" not in body_after_cli


def test_readonly_snapshot_excludes_non_promotable_current_revision(
    tmp_path: Path,
) -> None:
    live_path = tmp_path / "live" / "archive.sqlite3"
    ro_path = tmp_path / "shared-ro" / "archive.sqlite3"
    store = _store(live_path, readonly_export_path=ro_path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    # Demote the current extraction's immutable assessment to non-promotable
    # (simulating a legacy/reassessed non-FULL revision).
    demoted = assessment.model_copy(
        update={
            "access_state": AccessState.TEASER,
            "reason": "reassessed_teaser",
        }
    )
    with sqlite3.connect(live_path) as conn:
        conn.execute(
            "UPDATE extraction_assessments SET assessment_json = ?",
            (demoted.model_dump_json(),),
        )
        conn.commit()

    store.publish_readonly_snapshot()

    with sqlite3.connect(ro_path.as_uri() + "?mode=ro", uri=True) as conn:
        assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM extractions").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM fetches").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM article_fts").fetchone()[0] == 0
    assert store.integrity_check().ok is False
    bad_backup = store.backup(tmp_path / "demoted-backup.sqlite3")
    with pytest.raises(PersistenceError):
        ArchiveStore.restore_file(
            tmp_path / "restored-demoted.sqlite3",
            bad_backup,
            readonly_export_path=tmp_path / "restored-demoted-ro.sqlite3",
        )


def test_readonly_snapshot_excludes_mismatched_fetch_identity(
    tmp_path: Path,
) -> None:
    from pydantic import HttpUrl

    live_path = tmp_path / "live" / "archive.sqlite3"
    ro_path = tmp_path / "shared-ro" / "archive.sqlite3"
    store = _store(live_path, readonly_export_path=ro_path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    # Plant a second same-provider rejected fetch with a distinct article id and
    # point the extraction at it (valid SQLite FKs, mismatched fetch identity).
    other_url = "https://www.ft.com/content/99999999-9999-4999-8999-999999999999"
    other_fetch = fetch.model_copy(
        update={
            "requested_url": HttpUrl(other_url),
            "final_url": HttpUrl(other_url),
            "raw_html": b"<html><body>rejected other fetch</body></html>",
        }
    )
    other_assessment = ArticleAssessment(
        access_state=AccessState.AUTH_REQUIRED,
        provider_article_id="99999999-9999-4999-8999-999999999999",
        canonical_url=HttpUrl(other_url),
        identity_match=True,
        word_count=3,
        session_cookie_present=False,
        reason="auth_required",
    )
    store.save("ft", None, other_fetch, other_assessment, extraction)

    with sqlite3.connect(live_path) as conn:
        bad_fetch_id = conn.execute(
            "SELECT id FROM fetches WHERE final_url = ?", (other_url,)
        ).fetchone()[0]
        conn.execute(
            "UPDATE extractions SET fetch_id = ?",
            (bad_fetch_id,),
        )
        conn.commit()

    store.publish_readonly_snapshot()

    with sqlite3.connect(ro_path.as_uri() + "?mode=ro", uri=True) as conn:
        assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM extractions").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM fetches").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM article_fts").fetchone()[0] == 0
    assert store.integrity_check().ok is False
    bad_backup = store.backup(tmp_path / "demoted-backup.sqlite3")
    with pytest.raises(PersistenceError):
        ArchiveStore.restore_file(
            tmp_path / "restored-demoted.sqlite3",
            bad_backup,
            readonly_export_path=tmp_path / "restored-demoted-ro.sqlite3",
        )


def test_restore_recovers_legacy_wal_header_single_file_backup_on_readonly_mount(
    tmp_path: Path,
) -> None:
    import os

    live_path = tmp_path / "live" / "archive.sqlite3"
    backup_dir = tmp_path / "legacy-readonly-backup"
    backup_dir.mkdir(mode=0o700)
    backup_path = backup_dir / "archive.sqlite3"

    store = _store(live_path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    # Produce a quiescent single-file backup that still carries WAL header (2, 2)
    # and no -wal/-shm sidecars, matching backups written prior to DELETE-mode fix.
    with sqlite3.connect(live_path) as src, sqlite3.connect(backup_path) as dst:
        src.backup(dst)
    assert backup_path.read_bytes()[18:20] == b"\x02\x02"
    assert not Path(f"{backup_path}-wal").exists()
    assert not Path(f"{backup_path}-shm").exists()

    live_path.write_bytes(b"corrupt-target" * 32)
    os.chmod(backup_path, 0o444)
    os.chmod(backup_dir, 0o555)
    try:
        integrity = ArchiveStore.restore_file(live_path, backup_path)
        assert integrity.ok is True
        assert _store(live_path).get(article.id) == article
    finally:
        os.chmod(backup_dir, 0o700)
        os.chmod(backup_path, 0o600)


def test_readonly_snapshot_preserves_diagnostic_reassessment_and_redacts_rejected_url(
    tmp_path: Path,
) -> None:
    from pydantic import HttpUrl

    # Case 1: Legitimate diagnostic reassessment of identical accepted fetch
    # keeps integrity, backup/restore, and readonly snapshot consistent.
    diag_live = tmp_path / "diag" / "archive.sqlite3"
    diag_ro = tmp_path / "diag-ro" / "archive.sqlite3"
    diag_store = _store(diag_live, readonly_export_path=diag_ro)
    article, fetch, assessment, extraction = _accepted()
    diag_store.save("ft", article, fetch, assessment, extraction)
    diagnostic = assessment.model_copy(
        update={
            "access_state": AccessState.TEASER,
            "identity_match": False,
            "reason": "policy_reassessment_fixture",
        }
    )
    diag_store.save("ft", None, fetch, diagnostic, extraction)
    assert diag_store.integrity_check().ok is True
    backup_path = diag_store.backup(tmp_path / "diag-backup.sqlite3")
    restored_ro = tmp_path / "diag-restored-ro" / "archive.sqlite3"
    restored = ArchiveStore.restore_file(
        tmp_path / "diag-restored" / "archive.sqlite3",
        backup_path,
        readonly_export_path=restored_ro,
    )
    assert restored.ok is True
    diag_store.publish_readonly_snapshot()
    for snap in (diag_ro, restored_ro):
        with sqlite3.connect(snap.as_uri() + "?mode=ro", uri=True) as conn:
            assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1
            row = conn.execute("SELECT final_url FROM fetches").fetchone()
            assert row == (str(article.canonical_url),)

    # Case 2: Rejected login-redirect fetch for the same article with a later
    # retrieval timestamp tampered into extractions.fetch_id must never leak
    # its fetch ID, final_url, or retrieved_at into ro_path.
    live_path = tmp_path / "live" / "archive.sqlite3"
    ro_path = tmp_path / "shared-ro" / "archive.sqlite3"
    store = _store(live_path, readonly_export_path=ro_path)
    store.save("ft", article, fetch, assessment, extraction)

    login_url = "https://accounts.ft.com/login?location=secret-redirect"
    rejected_at = NOW + timedelta(days=10)
    rejected_fetch = fetch.model_copy(
        update={
            "final_url": HttpUrl(login_url),
            "retrieved_at": rejected_at,
            "raw_html": b"<html><body>sign in required</body></html>",
        }
    )
    rejected_assessment = ArticleAssessment(
        access_state=AccessState.AUTH_REQUIRED,
        provider_article_id=article.provider_article_id,
        canonical_url=article.canonical_url,
        identity_match=True,
        word_count=3,
        session_cookie_present=False,
        reason="auth_required",
    )
    store.save("ft", None, rejected_fetch, rejected_assessment, extraction)

    with sqlite3.connect(live_path) as conn:
        rejected_fetch_id = conn.execute(
            "SELECT id FROM fetches WHERE final_url = ?", (login_url,)
        ).fetchone()[0]
        extraction_created_at = conn.execute(
            "SELECT created_at FROM extractions"
        ).fetchone()[0]
        assert rejected_fetch_id > 1
        conn.execute(
            "UPDATE extractions SET fetch_id = ?",
            (rejected_fetch_id,),
        )
        conn.commit()

    store.publish_readonly_snapshot()
    with sqlite3.connect(ro_path.as_uri() + "?mode=ro", uri=True) as conn:
        row = conn.execute("SELECT id, final_url, retrieved_at FROM fetches").fetchone()
        assert row == (1, str(article.canonical_url), extraction_created_at)
        assert row[0] != rejected_fetch_id
        assert row[2] != rejected_at.isoformat()
        ext_fetch_id = conn.execute("SELECT fetch_id FROM extractions").fetchone()[0]
        assert ext_fetch_id == row[0]
    raw_bytes = ro_path.read_bytes()
    assert login_url.encode() not in raw_bytes
    assert rejected_at.isoformat().encode() not in raw_bytes


def test_restore_rejects_hot_rollback_journal_on_readonly_mount(
    tmp_path: Path,
) -> None:
    import os
    import subprocess
    import sys

    src_path = tmp_path / "origin" / "archive.sqlite3"
    store = _store(src_path)
    article, fetch, assessment, extraction = _accepted()
    store.save("ft", article, fetch, assessment, extraction)

    backup_dir = tmp_path / "ro-backup"
    backup_dir.mkdir(mode=0o700)
    backup_path = store.backup(backup_dir / "hot.sqlite3")

    # Simulate a crashed writer leaving dirty uncommitted pages + hot -journal.
    crash_script = (
        "import os, sqlite3, sys\n"
        "conn = sqlite3.connect(sys.argv[1])\n"
        "conn.execute('PRAGMA journal_mode=DELETE')\n"
        "conn.execute('PRAGMA cache_size=1')\n"
        "conn.execute('BEGIN IMMEDIATE')\n"
        "conn.execute(\"UPDATE articles SET headline = 'UNCOMMITTED'\")\n"
        "conn.execute('CREATE TABLE _spill(x BLOB)')\n"
        "for _ in range(32):\n"
        "    conn.execute('INSERT INTO _spill VALUES (?)', (b'z' * 4096,))\n"
        "os._exit(0)\n"
    )
    subprocess.run([sys.executable, "-c", crash_script, str(backup_path)], check=True)
    journal_path = Path(f"{backup_path}-journal")
    assert journal_path.exists()

    target_path = tmp_path / "target" / "archive.sqlite3"
    target_store = _store(target_path)
    target_store.save("ft", article, fetch, assessment, extraction)
    original_headline = target_store.get(article.id).headline

    os.chmod(backup_path, 0o444)
    os.chmod(journal_path, 0o444)
    os.chmod(backup_dir, 0o555)
    try:
        with pytest.raises(PersistenceError, match="restore failed"):
            ArchiveStore.restore_file(target_path, backup_path)
    finally:
        os.chmod(backup_dir, 0o700)
        os.chmod(backup_path, 0o600)
        os.chmod(journal_path, 0o600)

    assert _store(target_path).get(article.id).headline == original_headline


def test_restore_rejects_source_colliding_with_readonly_export_api_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from newsclip.cli import app
    from newsclip.tenancy import archive_file_path

    origin_path = tmp_path / "origin" / "archive.sqlite3"
    origin_store = _store(origin_path)
    article, fetch, assessment, extraction = _accepted()
    origin_store.save("ft", article, fetch, assessment, extraction)
    backup_path = origin_store.backup(tmp_path / "backup.sqlite3")
    backup_bytes_before = backup_path.read_bytes()

    target_path = tmp_path / "target" / "archive.sqlite3"
    target_store = _store(
        target_path, initialize=False, readonly_export_path=backup_path
    )
    with pytest.raises(PersistenceError, match="readonly archive export"):
        target_store.restore(backup_path)
    assert not target_path.exists()
    assert backup_path.read_bytes() == backup_bytes_before

    with pytest.raises(PersistenceError, match="readonly archive export"):
        ArchiveStore.restore_file(
            target_path, backup_path, readonly_export_path=backup_path
        )
    assert not target_path.exists()
    assert backup_path.read_bytes() == backup_bytes_before

    # Filesystem alias (hardlink/bind-mount inode with distinct resolved path)
    import os

    alias_backup = tmp_path / "alias" / "backup-link.sqlite3"
    alias_backup.parent.mkdir()
    os.link(backup_path, alias_backup)
    assert alias_backup.samefile(backup_path)
    assert alias_backup.resolve() != backup_path.resolve()

    with pytest.raises(PersistenceError, match="readonly archive export"):
        ArchiveStore.restore_file(
            target_path, alias_backup, readonly_export_path=backup_path
        )
    assert not target_path.exists()
    assert backup_path.read_bytes() == backup_bytes_before

    data_home = tmp_path / "cli-data"
    monkeypatch.setenv("NEWSCLIP_DATA_HOME", str(data_home))
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE", "1")
    monkeypatch.setenv("NEWSCLIP_SHARED_ARCHIVE_READONLY_PATH", str(backup_path))
    monkeypatch.delenv("NEWSCLIP_ARCHIVE_PATH", raising=False)
    monkeypatch.delenv("NEWSCLIP_API_URL", raising=False)
    monkeypatch.delenv("NEWSCLIP_REMOTE_URL", raising=False)
    cli_target = archive_file_path()
    assert not cli_target.exists()

    for candidate in (backup_path, alias_backup):
        result = CliRunner().invoke(app, ["archive-restore", str(candidate)])
        assert result.exit_code == 6
        assert "persistence operation failed" in result.output
        assert not cli_target.exists()
        assert backup_path.read_bytes() == backup_bytes_before
        with sqlite3.connect(backup_path.as_uri() + "?mode=ro", uri=True) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_readonly_export_and_restore_reject_archive_aliases_and_journal_sidecar(
    tmp_path: Path,
) -> None:
    import os

    live_dir = tmp_path / "live"
    live_path = live_dir / "archive.sqlite3"
    live_store = _store(live_path)
    article, fetch, assessment, extraction = _accepted()
    live_store.save("ft", article, fetch, assessment, extraction)

    # Hardlink alias of the live archive DB must be rejected as readonly export.
    alias_dir = tmp_path / "alias"
    alias_dir.mkdir()
    aliased_export = alias_dir / "exported.sqlite3"
    os.link(live_path, aliased_export)
    assert aliased_export.samefile(live_path)
    assert aliased_export.resolve() != live_path.resolve()

    with pytest.raises(PersistenceError, match="archive storage"):
        _store(live_path, initialize=False, readonly_export_path=aliased_export)
    with sqlite3.connect(live_path.as_uri() + "?mode=ro", uri=True) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION

    # Restoring from a backup named like the target's -journal sidecar must fail
    # before unlink/cleanup destroys the backup (and backup itself rejects it).
    journal_named_backup = live_dir / "archive.sqlite3-journal"
    with pytest.raises(PersistenceError, match="archive storage"):
        live_store.backup(journal_named_backup)
    staged_backup = live_store.backup(tmp_path / "staged.sqlite3")
    journal_named_backup.write_bytes(staged_backup.read_bytes())
    backup_bytes_before = journal_named_backup.read_bytes()

    with pytest.raises(PersistenceError, match="differ from archive"):
        ArchiveStore.restore_file(live_path, journal_named_backup)
    assert journal_named_backup.exists()
    assert journal_named_backup.read_bytes() == backup_bytes_before

    # Same protection when the backup collides with the readonly export -journal.
    export_target = tmp_path / "export" / "readonly.sqlite3"
    export_journal_backup = tmp_path / "export" / "readonly.sqlite3-journal"
    export_journal_backup.parent.mkdir()
    export_journal_backup.write_bytes(backup_bytes_before)

    with pytest.raises(PersistenceError, match="readonly archive export"):
        ArchiveStore.restore_file(
            tmp_path / "fresh" / "archive.sqlite3",
            export_journal_backup,
            readonly_export_path=export_target,
        )
    assert export_journal_backup.exists()
    assert export_journal_backup.read_bytes() == backup_bytes_before
