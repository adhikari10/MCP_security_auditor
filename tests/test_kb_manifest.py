"""
Integrity checks for the committed knowledge base (kb/).

These read the real kb/sources.json and the real files, so a document
that was edited without updating the manifest fails the test suite.
"""

import hashlib
import json

from auditor.rag.chunker import ALLOWED_CATEGORIES
from auditor.rag.embedder import EMBEDDING_DIM
from auditor.rag.ingest import KB_DIR, MANIFEST_NAME, build_chunks, load_manifest, read_source

# The fixed routing from the design: which category each finding needs.
REQUIRED_CATEGORIES = {"tool_poisoning", "excessive_agency", "secrets_exposure"}
REQUIRED_OWASP_IDS = {"LLM01", "LLM02", "LLM06"}


def committed():
    return [s for s in load_manifest() if not s.fetch_at_ingest]


def test_manifest_loads_and_has_the_planned_documents():
    sources = load_manifest()
    assert 5 <= len(sources) <= 6
    assert {s.owasp_id for s in sources} >= REQUIRED_OWASP_IDS


def test_every_entry_has_the_documented_fields():
    raw = json.loads((KB_DIR / MANIFEST_NAME).read_text(encoding="utf-8"))
    for entry in raw["sources"]:
        for key in ("title", "url", "version", "license", "category", "attribution"):
            assert entry.get(key), f"{entry.get('title')}: missing {key}"
        assert "sha256" in entry
        assert "owasp_id" in entry
        assert entry["category"] in ALLOWED_CATEGORIES


def test_sha256_of_committed_files_matches_manifest():
    sources = committed()
    assert len(sources) >= 4
    for source in sources:
        data = (KB_DIR / source.file).read_bytes()
        assert hashlib.sha256(data).hexdigest() == source.sha256, f"{source.file} does not match the manifest"


def test_citation_url_points_at_the_same_commit_as_the_committed_text():
    raw = json.loads((KB_DIR / MANIFEST_NAME).read_text(encoding="utf-8"))
    checked = 0
    for entry in raw["sources"]:
        if not entry.get("file"):
            continue
        # .../<owner>/<repo>/<40 hex commit>/<path> on raw.githubusercontent.com
        owner, repo, commit, path = entry["retrieved_from"].split("/", 6)[3:]
        assert len(commit) == 40
        assert entry["url"] == f"https://github.com/{owner}/{repo}/blob/{commit}/{path}"
        assert commit[:12] in entry["version"]
        checked += 1
    assert checked >= 4


def test_no_unlisted_documents_in_kb():
    listed = {(KB_DIR / s.file).resolve() for s in committed()}
    allowed_extra = {(KB_DIR / MANIFEST_NAME).resolve(), (KB_DIR / "README.md").resolve()}
    on_disk = {p.resolve() for p in KB_DIR.rglob("*") if p.is_file()}
    assert on_disk - listed - allowed_extra == set()


def test_fetch_at_ingest_sources_have_no_committed_text():
    fetched = [s for s in load_manifest() if s.fetch_at_ingest]
    assert fetched, "expected at least one fetch_at_ingest source"
    for source in fetched:
        assert source.file is None


def test_committed_sources_name_an_open_license():
    for source in committed():
        assert source.license.startswith(("CC-BY-SA-4.0", "CC-BY-4.0")), source.license


def test_real_documents_chunk_cleanly():
    from auditor.rag.chunker import MAX_CHARS, embedding_text

    seen_categories = set()
    for source in committed():
        text, _ = read_source(source)
        chunks = build_chunks(source, text)
        assert len(chunks) >= 5, source.title
        names = [c.section for c in chunks]
        assert len(names) == len(set(names)), f"duplicate section names in {source.title}"
        for c in chunks:
            assert c.source_url == source.url
            assert c.category in ALLOWED_CATEGORIES
            # The limit is on what the model reads: section name plus content.
            assert len(embedding_text(c)) <= MAX_CHARS, c.section
            assert "```mermaid" not in c.content
            assert embedding_text(c).strip()
            seen_categories.add(c.category)
    assert seen_categories >= REQUIRED_CATEGORIES
    assert EMBEDDING_DIM == 384


def test_owasp_documents_are_tagged_as_the_routing_expects():
    by_id = {s.owasp_id: s for s in committed() if s.owasp_id}
    assert by_id["LLM01"].category == "tool_poisoning"
    assert by_id["LLM02"].category == "secrets_exposure"
    assert by_id["LLM06"].category == "excessive_agency"
