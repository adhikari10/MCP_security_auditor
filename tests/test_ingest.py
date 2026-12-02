"""
Tests for ingestion.

Most of the logic is tested without PostgreSQL, using a small in-memory
stand-in for the connection. The tests at the bottom run against the
real database and are skipped when it is not running, the same way
tests/test_db.py does it.
"""

import copy
import hashlib

import pytest

from auditor.rag import ingest
from auditor.rag.embedder import EMBEDDING_DIM
from auditor.rag.ingest import (
    Source,
    SourceError,
    Stored,
    build_chunks,
    check_redirect,
    check_unpinned_change,
    chunk_rows,
    decide_action,
    html_to_markdown,
    ingest_source,
    parse_manifest,
    read_source,
    run,
    to_pgvector,
)

LONG = "This sentence is here to make the section long enough to stand alone. " * 6
DOC_V1 = f"## Doc\n\n### First\n\n{LONG}\n\n### Second\n\n{LONG}\n"
DOC_V2 = f"## Doc\n\n### First\n\n{LONG}\n\n### Second\n\n{LONG}\n\n### Third\n\n{LONG}\n"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class FakeEmbedder:
    def __init__(self, dim=EMBEDDING_DIM):
        self.dim = dim
        self.texts: list[str] = []

    def embed(self, texts):
        self.texts.extend(texts)
        return [[float(len(t))] + [0.0] * (self.dim - 1) for t in texts]


class FailingEmbedder:
    def embed(self, texts):
        raise RuntimeError("model exploded")


def make_source(**overrides) -> Source:
    values = dict(
        title="Test doc", url="https://example.test/doc", version="v1", license="CC-BY-4.0",
        category="tool_poisoning", owasp_id="LLM01", sha256=None, file=None, fetch_at_ingest=True,
    )
    values.update(overrides)
    return Source(**values)


# ---------- in-memory stand-in for the database ----------

class FakeConn:
    """Understands exactly the statements ingest.py sends, nothing more.

    It also refuses any statement that arrives without parameters, which
    is a cheap check that all SQL stays parameterized.
    """

    def __init__(self):
        self.sources: dict[str, dict] = {}
        self.chunks: list[dict] = []
        self.next_id = 1
        self.statements: list[str] = []
        self.commits = 0
        self.fail_on_chunk_insert = False

    def cursor(self):
        return FakeCursor(self)

    def transaction(self):
        return FakeTransaction(self)


class FakeTransaction:
    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        self.saved = (copy.deepcopy(self.conn.sources), copy.deepcopy(self.conn.chunks), self.conn.next_id)

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.conn.commits += 1
        else:
            self.conn.sources, self.conn.chunks, self.conn.next_id = self.saved
        return False


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows

    def execute(self, sql, params=None):
        c = self.conn
        c.statements.append(sql)
        assert "%s" in sql or sql.startswith("SELECT url FROM sources ORDER BY"), f"unexpected raw SQL: {sql}"
        if sql.startswith("SELECT id, sha256, title, version FROM sources WHERE url"):
            row = c.sources.get(params[0])
            self.rows = [(row["id"], row["sha256"], row["title"], row["version"])] if row else []
        elif sql.startswith("SELECT section, category, owasp_id, content FROM chunks WHERE source_id"):
            self.rows = [(ch["section"], ch["category"], ch["owasp_id"], ch["content"])
                         for ch in c.chunks if ch["source_id"] == params[0]]
        elif sql.startswith("INSERT INTO sources"):
            title, url, version, digest = params
            row = c.sources.get(url)
            if row is None:
                row = c.sources[url] = {"id": c.next_id}
                c.next_id += 1
            row.update(title=title, version=version, sha256=digest)
            self.rows = [(row["id"],)]
        elif sql.startswith("DELETE FROM chunks WHERE source_id"):
            c.chunks = [ch for ch in c.chunks if ch["source_id"] != params[0]]
        elif sql.startswith("SELECT url FROM sources ORDER BY"):
            self.rows = [(url,) for url in sorted(c.sources)]
        elif sql.startswith("DELETE FROM sources WHERE url"):
            row = c.sources.pop(params[0], None)
            if row:
                c.chunks = [ch for ch in c.chunks if ch["source_id"] != row["id"]]
        else:
            raise AssertionError(f"FakeConn does not know this statement: {sql}")

    def executemany(self, sql, rows):
        c = self.conn
        c.statements.append(sql)
        assert sql.startswith("INSERT INTO chunks") and sql.count("%s") == 6
        if c.fail_on_chunk_insert:
            raise RuntimeError("database went away")
        for source_id, section, category, owasp_id, content, embedding in rows:
            assert isinstance(embedding, str) and embedding.startswith("[")
            c.chunks.append(dict(source_id=source_id, section=section, category=category,
                                 owasp_id=owasp_id, content=content, embedding=embedding))


# ---------- pure helpers ----------

def stored_for(source, doc, **overrides):
    values = dict(sha256=sha(doc), title=source.title, version=source.version,
                  chunks=chunk_rows(build_chunks(source, doc)))
    values.update(overrides)
    return Stored(**values)


def test_decide_action_add_skip_update():
    source = make_source()
    chunks = build_chunks(source, DOC_V1)
    same = stored_for(source, DOC_V1)
    assert decide_action(None, source, sha(DOC_V1), chunks) == "add"
    assert decide_action(same, source, sha(DOC_V1), chunks) == "skip"
    assert decide_action(same, source, sha(DOC_V1), chunks, force=True) == "update"
    assert decide_action(None, source, sha(DOC_V1), chunks, force=True) == "add"
    assert decide_action(same, source, sha(DOC_V2), build_chunks(source, DOC_V2)) == "update"


def test_decide_action_sees_changes_that_leave_the_document_hash_alone():
    source = make_source()
    chunks = build_chunks(source, DOC_V1)
    digest = sha(DOC_V1)
    # Title or version edited in the manifest.
    assert decide_action(stored_for(source, DOC_V1, title="Old title"), source, digest, chunks) == "update"
    assert decide_action(stored_for(source, DOC_V1, version="v0"), source, digest, chunks) == "update"
    # Category, owasp_id or skip_sections edited in the manifest.
    stored = stored_for(source, DOC_V1)
    for edited in (make_source(category="general"), make_source(owasp_id=None), make_source(skip_sections=("Second",))):
        assert decide_action(stored, edited, digest, build_chunks(edited, DOC_V1)) == "update"
    # Chunking rules changed, so the stored rows no longer match.
    old_rows = stored_for(source, DOC_V1, chunks=(("Doc", "tool_poisoning", "LLM01", "one big old chunk"),))
    assert decide_action(old_rows, source, digest, chunks) == "update"


def test_unpinned_source_that_changed_is_refused():
    unpinned = make_source()
    stored = stored_for(unpinned, DOC_V1)
    check_unpinned_change(unpinned, None, sha(DOC_V2))  # first ingest: nothing to compare with
    check_unpinned_change(unpinned, stored, sha(DOC_V1))  # same as last time
    with pytest.raises(SourceError, match="not pinned") as error:
        check_unpinned_change(unpinned, stored, sha(DOC_V2))
    assert sha(DOC_V2) in str(error.value) and "--accept-changed" in str(error.value)
    check_unpinned_change(unpinned, stored, sha(DOC_V2), accept_changed=True)
    # A pinned source was already checked against the manifest in read_source.
    check_unpinned_change(make_source(sha256=sha(DOC_V2)), stored, sha(DOC_V2))


def test_to_pgvector_format():
    assert to_pgvector([1, 0.5, -2.0]) == "[1.0,0.5,-2.0]"
    assert to_pgvector([1e-7]) == "[1e-07]"


def test_html_to_markdown_keeps_headings_and_text_and_drops_scripts():
    html = (
        "<!DOCTYPE html><html><head><title>T</title><style>p{}</style></head><body>"
        "<nav><a href='/'>Home</a></nav>"
        "<h1>Tool Poisoning</h1><p>Hidden <b>instructions</b> in descriptions.</p>"
        "<script>alert('x')</script>"
        "<h2>\n  Mitigation\n</h2><ul><li>Show descriptions</li><li>Pin versions</li></ul>"
        "<footer>Copyright</footer></body></html>"
    )
    md = html_to_markdown(html)
    assert "# Tool Poisoning" in md.splitlines()
    assert "## Mitigation" in md.splitlines()
    assert "Hidden instructions in descriptions." in md
    assert "- Show descriptions" in md and "- Pin versions" in md
    for gone in ("alert", "Home", "Copyright", "p{}", "<"):
        assert gone not in md


def test_html_to_markdown_drops_text_a_browser_would_not_show():
    html = (
        "<html><body><h1>Title</h1><p>Visible one.</p>"
        "<div style='color:red; display: none'>SECRET-A <p>nested SECRET-B</p></div>"
        "<span hidden>SECRET-C</span>"
        "<p aria-hidden='true'>SECRET-D</p>"
        "<div style='visibility:hidden'>SECRET-E<br>still hidden SECRET-F</div>"
        "<p>Visible two.<p>Visible three, after an unclosed paragraph.</p>"
        "<div aria-hidden='false' style='display:block'>Visible four.</div>"
        "</body></html>"
    )
    md = html_to_markdown(html)
    assert "SECRET" not in md
    for kept in ("Visible one.", "Visible two.", "Visible three", "Visible four."):
        assert kept in md


# ---------- manifest validation ----------

def entry(**overrides):
    values = {
        "title": "Doc", "url": "https://example.test/doc", "version": "v1", "license": "CC-BY-4.0",
        "category": "general", "owasp_id": None, "file": "doc.md", "sha256": "a" * 64,
    }
    values.update(overrides)
    return values


def test_parse_manifest_accepts_a_good_entry():
    [source] = parse_manifest({"sources": [entry(
        section_categories=[{"match": "Agency", "category": "excessive_agency", "owasp_id": "LLM06"}],
        skip_sections=["Links"],
    )]})
    assert source.file == "doc.md" and not source.fetch_at_ingest
    assert source.section_rules[0].category == "excessive_agency"
    assert source.skip_sections == ("Links",)


@pytest.mark.parametrize("bad, message", [
    (entry(category="tool_poisonning"), "Unknown category"),
    (entry(title=""), "'title' is missing"),
    (entry(license=None), "'license' is missing"),
    (entry(url="http://example.test/doc"), "https://"),
    (entry(sha256="abc"), "sha256 must be"),
    (entry(sha256=None), "needs a sha256"),
    (entry(file="../outside.md"), "inside kb/"),
    (entry(file="/etc/passwd"), "inside kb/"),
    (entry(file=None), "exactly one of"),
    (entry(fetch_at_ingest=True), "exactly one of"),
    (entry(fetch_at_ingest="yes", file=None), "true or false"),
    (entry(section_categories=[{"match": "X", "category": "nope"}]), "Unknown category"),
])
def test_parse_manifest_fails_loudly(bad, message):
    with pytest.raises(ValueError, match=message):
        parse_manifest({"sources": [bad]})


def test_parse_manifest_rejects_duplicate_urls_and_wrong_shape():
    with pytest.raises(ValueError, match="appears twice"):
        parse_manifest({"sources": [entry(), entry(file="other.md")]})
    with pytest.raises(ValueError, match="'sources' list"):
        parse_manifest({"docs": []})


def test_fetch_entry_may_leave_sha256_unpinned():
    [source] = parse_manifest({"sources": [entry(file=None, fetch_at_ingest=True, sha256=None)]})
    assert source.fetch_at_ingest and source.sha256 is None


# ---------- reading sources ----------

def test_read_source_from_file_checks_the_hash(tmp_path):
    (tmp_path / "doc.md").write_text(DOC_V1, encoding="utf-8")
    good = make_source(file="doc.md", fetch_at_ingest=False, sha256=sha(DOC_V1))
    assert read_source(good, tmp_path) == (DOC_V1, sha(DOC_V1))

    tampered = make_source(file="doc.md", fetch_at_ingest=False, sha256="0" * 64)
    with pytest.raises(SourceError, match="sha256 mismatch"):
        read_source(tampered, tmp_path)


def test_read_source_missing_file_is_a_source_error(tmp_path):
    with pytest.raises(SourceError, match="cannot read"):
        read_source(make_source(file="nope.md", fetch_at_ingest=False, sha256="0" * 64), tmp_path)


def test_read_source_fetches_and_hashes_raw_bytes(tmp_path):
    html = b"<html><body><h1>Title</h1><p>Body text.</p></body></html>"
    calls = []

    def fake_fetch(url):
        calls.append(url)
        return html

    text, digest = read_source(make_source(), tmp_path, fetch=fake_fetch)
    assert calls == ["https://example.test/doc"]
    assert text.startswith("# Title") and "<h1>" not in text
    # For HTML the hash is taken from the extracted text, see the next test.
    assert digest == sha(text)


def test_html_hash_ignores_markup_noise_but_not_text_changes(tmp_path):
    page = "<html><head><meta name='nonce' content='{n}'></head><body><h1>Title</h1><p>{body}</p></body></html>"
    read = lambda n, body: read_source(make_source(), tmp_path, fetch=lambda url: page.format(n=n, body=body).encode())
    assert read("111", "Body text.")[1] == read("222", "Body text.")[1]
    assert read("111", "Body text.")[1] != read("111", "Other text.")[1]


def test_non_html_download_is_hashed_as_raw_bytes(tmp_path):
    raw = b"# Title\n\nPlain markdown.\n"
    assert read_source(make_source(), tmp_path, fetch=lambda url: raw) == (raw.decode(), hashlib.sha256(raw).hexdigest())


def test_read_source_rejects_a_page_without_the_expected_text(tmp_path):
    source = make_source(must_contain=("Tool Poisoning",))
    ok = b"<html><body><h1>Tool poisoning attacks</h1><p>Text.</p></body></html>"
    assert "poisoning" in read_source(source, tmp_path, fetch=lambda url: ok)[0]
    moved = b"<html><body><h1>Page moved</h1><p>Find us at our new home.</p></body></html>"
    with pytest.raises(SourceError, match="expected text 'Tool Poisoning'"):
        read_source(source, tmp_path, fetch=lambda url: moved)


def test_read_source_pinned_fetch_refuses_changed_content(tmp_path):
    pinned = make_source(sha256="0" * 64)
    with pytest.raises(SourceError, match="sha256 mismatch"):
        read_source(pinned, tmp_path, fetch=lambda url: b"# changed page\n\ntext")


def test_fetch_url_refuses_plain_http():
    with pytest.raises(SourceError, match="non-https"):
        ingest.fetch_url("http://example.test/doc")


def patch_open(monkeypatch, opened):
    """Replace the network call inside fetch_url. `opened` gets the request."""
    monkeypatch.setattr(ingest.urllib.request.OpenerDirector, "open", lambda self, request, timeout=None: opened(request))


def test_fetch_url_turns_network_errors_into_source_errors(monkeypatch):
    import urllib.error

    def boom(request):
        raise urllib.error.URLError("no route")

    patch_open(monkeypatch, boom)
    with pytest.raises(SourceError, match="could not download"):
        ingest.fetch_url("https://example.test/doc")


def test_fetch_url_refuses_oversized_downloads(monkeypatch):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def geturl(self):
            return "https://example.test/doc"

        def read(self, n):
            return b"x" * n

    patch_open(monkeypatch, lambda request: Response())
    with pytest.raises(SourceError, match="larger than"):
        ingest.fetch_url("https://example.test/doc")


def test_redirect_rule():
    start = "https://example.test/doc"
    check_redirect(start, "https://example.test/moved/doc")
    check_redirect(start, "https://EXAMPLE.test:443/doc")
    with pytest.raises(SourceError, match="non-https"):
        check_redirect(start, "http://example.test/doc")
    for other in ("https://evil.test/doc", "https://example.test.evil.test/doc", "https://sub.example.test/doc",
                  "https://example.test@evil.test/doc"):
        with pytest.raises(SourceError, match="another host"):
            check_redirect(start, other)


def test_redirect_handler_checks_every_hop():
    import urllib.request

    handler = ingest._SameHostHttpsRedirects("https://example.test/doc")
    request = urllib.request.Request("https://example.test/doc")
    # Same host, relative Location header: allowed, and a new request comes back.
    follow = handler.redirect_request(request, None, 302, "Found", {}, "/moved")
    assert follow.full_url == "https://example.test/moved"
    # An http hop in the middle is refused even if a later hop would be https again.
    with pytest.raises(SourceError, match="non-https"):
        handler.redirect_request(request, None, 301, "Moved", {}, "http://example.test/doc")
    with pytest.raises(SourceError, match="another host"):
        handler.redirect_request(request, None, 302, "Found", {}, "https://evil.test/doc")


def test_fetch_url_installs_the_redirect_handler_and_checks_the_final_url(monkeypatch):
    seen = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def geturl(self):
            return "https://evil.test/doc"

        def read(self, n):
            return b"text"

    def fake_open(self, request, timeout=None):
        seen["handlers"] = [type(h).__name__ for h in self.handlers]
        return Response()

    monkeypatch.setattr(ingest.urllib.request.OpenerDirector, "open", fake_open)
    with pytest.raises(SourceError, match="another host"):
        ingest.fetch_url("https://example.test/doc")
    assert "_SameHostHttpsRedirects" in seen["handlers"]
    assert "HTTPRedirectHandler" not in seen["handlers"]  # ours replaces the default one


# ---------- ingest flow against the in-memory connection ----------

def test_new_source_is_added_with_tagged_chunks():
    conn, embedder, source = FakeConn(), FakeEmbedder(), make_source()
    action, count = ingest_source(conn, source, DOC_V1, sha(DOC_V1), embedder)
    assert (action, count) == ("add", 2)
    assert conn.sources[source.url]["sha256"] == sha(DOC_V1)
    assert [c["section"] for c in conn.chunks] == ["Doc > First", "Doc > Second"]
    assert all(c["category"] == "tool_poisoning" and c["owasp_id"] == "LLM01" for c in conn.chunks)
    # The section name is embedded together with the content.
    assert embedder.texts[0].startswith("Doc > First\n")
    assert conn.commits == 1


def test_unchanged_source_is_skipped_without_embedding_or_writing():
    conn, source = FakeConn(), make_source()
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    before = (copy.deepcopy(conn.sources), copy.deepcopy(conn.chunks), conn.commits)

    # FailingEmbedder proves the embedder is never called on a skip.
    assert ingest_source(conn, source, DOC_V1, sha(DOC_V1), FailingEmbedder()) == ("skip", 0)
    assert (conn.sources, conn.chunks, conn.commits) == before


def test_changed_source_replaces_its_chunks_and_keeps_its_id():
    conn, source = FakeConn(), make_source()
    other = make_source(url="https://example.test/other", title="Other")
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    ingest_source(conn, other, DOC_V1, sha(DOC_V1), FakeEmbedder())
    source_id = conn.sources[source.url]["id"]

    newer = make_source(version="v2", sha256=sha(DOC_V2))
    assert ingest_source(conn, newer, DOC_V2, sha(DOC_V2), FakeEmbedder()) == ("update", 3)
    assert conn.sources[source.url] == {"id": source_id, "title": "Test doc", "version": "v2", "sha256": sha(DOC_V2)}
    mine = [c for c in conn.chunks if c["source_id"] == source_id]
    assert [c["section"] for c in mine] == ["Doc > First", "Doc > Second", "Doc > Third"]
    # The other source is untouched.
    assert len([c for c in conn.chunks if c["source_id"] == conn.sources[other.url]["id"]]) == 2


def test_force_rebuilds_an_unchanged_source():
    conn, source = FakeConn(), make_source()
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    assert ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder(), force=True) == ("update", 2)
    assert len(conn.chunks) == 2


def test_failure_while_writing_rolls_the_source_back():
    conn, source = FakeConn(), make_source()
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    before = (copy.deepcopy(conn.sources), copy.deepcopy(conn.chunks))

    conn.fail_on_chunk_insert = True
    with pytest.raises(RuntimeError, match="database went away"):
        ingest_source(conn, make_source(sha256=sha(DOC_V2)), DOC_V2, sha(DOC_V2), FakeEmbedder())
    # Old hash and old chunks are still there, so the next run retries.
    assert (conn.sources, conn.chunks) == before


def test_embedder_failure_happens_before_any_write():
    conn, source = FakeConn(), make_source()
    with pytest.raises(RuntimeError, match="model exploded"):
        ingest_source(conn, source, DOC_V1, sha(DOC_V1), FailingEmbedder())
    assert conn.sources == {} and conn.chunks == [] and conn.commits == 0


def test_wrong_vector_size_is_rejected_before_any_write():
    conn = FakeConn()
    with pytest.raises(ValueError, match="expected 384"):
        ingest_source(conn, make_source(), DOC_V1, sha(DOC_V1), FakeEmbedder(dim=3))
    assert conn.sources == {} and conn.chunks == []


def test_document_without_chunks_keeps_existing_data():
    conn, source = FakeConn(), make_source()
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    with pytest.raises(SourceError, match="no chunks"):
        ingest_source(conn, source, "", sha(""), FakeEmbedder(), accept_changed=True)
    assert len(conn.chunks) == 2


def test_manifest_edit_reingests_even_though_the_document_is_unchanged():
    conn, source = FakeConn(), make_source()
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    assert ingest_source(conn, source, DOC_V1, sha(DOC_V1), FailingEmbedder()) == ("skip", 0)

    retagged = make_source(category="general", owasp_id=None)
    assert ingest_source(conn, retagged, DOC_V1, sha(DOC_V1), FakeEmbedder()) == ("update", 2)
    assert {(c["category"], c["owasp_id"]) for c in conn.chunks} == {("general", None)}

    trimmed = make_source(category="general", owasp_id=None, skip_sections=("Second",))
    assert ingest_source(conn, trimmed, DOC_V1, sha(DOC_V1), FakeEmbedder()) == ("update", 1)
    assert [c["section"] for c in conn.chunks] == ["Doc > First"]

    renamed = make_source(category="general", owasp_id=None, skip_sections=("Second",), title="New title", version="v9")
    assert ingest_source(conn, renamed, DOC_V1, sha(DOC_V1), FakeEmbedder()) == ("update", 1)
    assert conn.sources[source.url]["title"] == "New title" and conn.sources[source.url]["version"] == "v9"
    assert ingest_source(conn, renamed, DOC_V1, sha(DOC_V1), FailingEmbedder()) == ("skip", 0)


def test_changed_unpinned_source_keeps_old_chunks_until_accepted():
    conn, source = FakeConn(), make_source()
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    before = (copy.deepcopy(conn.sources), copy.deepcopy(conn.chunks))

    with pytest.raises(SourceError, match="not pinned"):
        ingest_source(conn, source, DOC_V2, sha(DOC_V2), FakeEmbedder())
    assert (conn.sources, conn.chunks) == before

    assert ingest_source(conn, source, DOC_V2, sha(DOC_V2), FakeEmbedder(), accept_changed=True) == ("update", 3)
    assert conn.sources[source.url]["sha256"] == sha(DOC_V2)


def test_all_statements_are_parameterized_and_free_of_document_text():
    conn = FakeConn()
    marker = "MARKER'; DROP TABLE chunks; --"
    doc = f"## Doc\n\n{marker} {LONG}\n"
    ingest_source(conn, make_source(title=marker), doc, sha(doc), FakeEmbedder())
    assert conn.statements
    assert all("MARKER" not in sql for sql in conn.statements)
    assert marker in conn.chunks[0]["content"]
    assert conn.sources["https://example.test/doc"]["title"] == marker


# ---------- run(): the whole loop ----------

def write_kb(tmp_path):
    (tmp_path / "doc.md").write_text(DOC_V1, encoding="utf-8")
    local = make_source(file="doc.md", fetch_at_ingest=False, sha256=sha(DOC_V1),
                        url="https://example.test/local", title="Local doc")
    remote = make_source(url="https://example.test/remote", title="Remote doc")
    return local, remote


def test_run_is_idempotent(tmp_path):
    local, remote = write_kb(tmp_path)
    conn, lines = FakeConn(), []
    fetch = lambda url: DOC_V2.encode()

    assert run(conn, [local, remote], FakeEmbedder(), tmp_path, fetch, out=lines.append) == 0
    assert len(conn.chunks) == 5
    assert any("added" in line and "Local doc (2 chunks)" in line for line in lines)
    assert any("not pinned" in line and sha(DOC_V2) in line for line in lines)

    snapshot = (copy.deepcopy(conn.sources), copy.deepcopy(conn.chunks))
    lines.clear()
    assert run(conn, [local, remote], FailingEmbedder(), tmp_path, fetch, out=lines.append) == 0
    assert (conn.sources, conn.chunks) == snapshot
    assert [line.split()[0] for line in lines] == ["unchanged", "unchanged"]


def test_run_reports_a_failed_fetch_and_still_ingests_the_rest(tmp_path):
    local, remote = write_kb(tmp_path)
    conn, lines = FakeConn(), []

    def offline(url):
        raise SourceError(f"could not download {url}: network unreachable")

    assert run(conn, [remote, local], FakeEmbedder(), tmp_path, offline, out=lines.append) == 1
    assert list(conn.sources) == [local.url]
    text = "\n".join(lines)
    assert "FAILED     Remote doc: could not download" in text
    assert "downloaded at ingest" in text


def test_run_refuses_a_changed_unpinned_page_and_says_how_to_accept_it(tmp_path):
    _, remote = write_kb(tmp_path)
    conn, lines = FakeConn(), []
    run(conn, [remote], FakeEmbedder(), tmp_path, lambda url: DOC_V1.encode(), out=lines.append)

    lines.clear()
    changed = lambda url: DOC_V2.encode()
    assert run(conn, [remote], FakeEmbedder(), tmp_path, changed, out=lines.append) == 1
    assert len(conn.chunks) == 2  # the old chunks are still there
    assert "FAILED     Remote doc" in lines[0] and sha(DOC_V2) in lines[0] and "--accept-changed" in lines[0]

    assert run(conn, [remote], FakeEmbedder(), tmp_path, changed, accept_changed=True, out=lines.append) == 0
    assert len(conn.chunks) == 3

    # Pinning the new hash in the manifest works too.
    conn2 = FakeConn()
    run(conn2, [remote], FakeEmbedder(), tmp_path, lambda url: DOC_V1.encode(), out=lines.append)
    pinned = make_source(url=remote.url, title=remote.title, sha256=sha(DOC_V2))
    assert run(conn2, [pinned], FakeEmbedder(), tmp_path, changed, out=lines.append) == 0
    assert len(conn2.chunks) == 3


def test_run_refuses_a_tampered_file(tmp_path):
    local, _ = write_kb(tmp_path)
    (tmp_path / "doc.md").write_text(DOC_V1 + "\nSneaky extra line.\n", encoding="utf-8")
    conn, lines = FakeConn(), []
    assert run(conn, [local], FakeEmbedder(), tmp_path, out=lines.append) == 1
    assert conn.sources == {} and "sha256 mismatch" in lines[0]


def test_run_only_loads_the_real_model_when_something_changed(tmp_path, monkeypatch):
    local, _ = write_kb(tmp_path)
    conn, loaded = FakeConn(), []

    def fake_get_embedder():
        loaded.append(1)
        return FakeEmbedder()

    monkeypatch.setattr(ingest, "get_embedder", fake_get_embedder)
    run(conn, [local], None, tmp_path, out=lambda line: None)
    assert loaded == [1]
    run(conn, [local], None, tmp_path, out=lambda line: None)
    assert loaded == [1]


def test_run_lists_orphans_and_prunes_only_when_asked(tmp_path):
    local, remote = write_kb(tmp_path)
    conn, lines = FakeConn(), []
    fetch = lambda url: DOC_V2.encode()
    run(conn, [local, remote], FakeEmbedder(), tmp_path, fetch, out=lines.append)

    lines.clear()
    run(conn, [local], FakeEmbedder(), tmp_path, fetch, out=lines.append)
    assert remote.url in conn.sources
    assert any("not in manifest" in line and remote.url in line for line in lines)

    run(conn, [local], FakeEmbedder(), tmp_path, fetch, prune=True, out=lines.append)
    assert list(conn.sources) == [local.url]
    assert len(conn.chunks) == 2


def test_main_reports_a_missing_database(monkeypatch, capsys):
    import auditor.rag.db as db

    def no_db():
        raise RuntimeError("POSTGRES_PASSWORD is not set in .env")

    monkeypatch.setattr(db, "connect", no_db)
    assert ingest.main([]) == 1
    assert "Could not connect" in capsys.readouterr().out


# ---------- real database (skipped when it is not running) ----------

try:
    from auditor.rag.db import connect
    _probe = connect()
    _probe.close()
    DB_AVAILABLE = True
except Exception:
    DB_AVAILABLE = False

needs_db = pytest.mark.skipif(not DB_AVAILABLE, reason="database not running (docker compose up -d)")


@pytest.fixture
def conn():
    connection = connect()
    yield connection
    # Nothing is committed, so the rollback removes everything the test did.
    connection.rollback()
    connection.close()


def db_chunks(connection, url):
    with connection.cursor() as cur:
        cur.execute(
            "SELECT c.section, c.category, c.owasp_id FROM chunks c JOIN sources s ON s.id = c.source_id "
            "WHERE s.url = %s ORDER BY c.id", (url,))
        return cur.fetchall()


@needs_db
def test_db_add_skip_update(conn):
    source = make_source(url="https://example.test/ingest-db-test")
    assert ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder()) == ("add", 2)
    assert db_chunks(conn, source.url) == [
        ("Doc > First", "tool_poisoning", "LLM01"), ("Doc > Second", "tool_poisoning", "LLM01")]

    assert ingest_source(conn, source, DOC_V1, sha(DOC_V1), FailingEmbedder()) == ("skip", 0)
    with pytest.raises(SourceError, match="not pinned"):
        ingest_source(conn, source, DOC_V2, sha(DOC_V2), FakeEmbedder())
    pinned = make_source(url=source.url, sha256=sha(DOC_V2))
    assert ingest_source(conn, pinned, DOC_V2, sha(DOC_V2), FakeEmbedder()) == ("update", 3)
    assert len(db_chunks(conn, source.url)) == 3
    retagged = make_source(url=source.url, sha256=sha(DOC_V2), category="general", owasp_id=None)
    assert ingest_source(conn, retagged, DOC_V2, sha(DOC_V2), FakeEmbedder()) == ("update", 3)
    assert {row[1:] for row in db_chunks(conn, source.url)} == {("general", None)}

    with conn.cursor() as cur:
        cur.execute("SELECT count(*), max(sha256) FROM sources WHERE url = %s", (source.url,))
        assert cur.fetchone() == (1, sha(DOC_V2))


@needs_db
def test_db_ingested_chunks_are_searchable(conn):
    source = make_source(url="https://example.test/ingest-db-search")
    ingest_source(conn, source, DOC_V1, sha(DOC_V1), FakeEmbedder())
    with conn.cursor() as cur:
        cur.execute(
            "SELECT count(*) FROM chunks c JOIN sources s ON s.id = c.source_id "
            "WHERE s.url = %s AND c.tsv @@ plainto_tsquery('english', 'sentence') "
            "AND vector_dims(c.embedding) = %s", (source.url, EMBEDDING_DIM))
        assert cur.fetchone()[0] == 2


@needs_db
def test_db_real_manifest_ingests_and_is_idempotent(conn):
    from auditor.rag.ingest import load_manifest

    sources = [s for s in load_manifest() if not s.fetch_at_ingest]
    lines = []
    assert run(conn, sources, FakeEmbedder(), out=lines.append) == 0
    lines.clear()
    assert run(conn, sources, FailingEmbedder(), out=lines.append) == 0
    assert [line.split()[0] for line in lines[:len(sources)]] == ["unchanged"] * len(sources)
