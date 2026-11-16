"""
Loads the knowledge base (kb/sources.json) into PostgreSQL.

Run from the project root, with the database up:
    python -m auditor.rag.ingest            # load new and changed sources
    python -m auditor.rag.ingest --force    # rebuild every source
    python -m auditor.rag.ingest --prune    # also delete sources no longer in the manifest

    python -m auditor.rag.ingest --accept-changed   # see "unpinned sources" below

Safe to run again and again. For each source it chunks the document and
compares the result with what the database already holds (hash, title,
version and every chunk's section, tags and text):
  - identical    -> skipped, nothing is touched and the model is not loaded
  - new source   -> embedded and inserted
  - anything differs (document, manifest tags or chunking rules)
                 -> old chunks deleted and new ones inserted

Unpinned sources: a fetch_at_ingest source with "sha256": null is taken
on trust the first time. After that, if the page hashes differently,
ingest refuses it and keeps the old chunks until you pin the new hash in
the manifest or pass --accept-changed.
Each source is written in one transaction, so a crash half way never
leaves a source with half of its chunks.

The knowledge base is a trust boundary. Documents are data only. A
committed file must match the hash in the manifest or it is refused.
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from auditor.rag.chunker import Chunk, SectionRule, chunk_markdown, embedding_text, validate_category
from auditor.rag.embedder import Embedder, check_vectors, get_embedder

KB_DIR = Path(__file__).resolve().parent.parent.parent / "kb"
MANIFEST_NAME = "sources.json"

FETCH_TIMEOUT_SECONDS = 20
FETCH_MAX_BYTES = 2_000_000

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class SourceError(Exception):
    """A problem with one source. Ingest reports it and moves on to the next."""


@dataclass(frozen=True)
class Source:
    title: str
    url: str
    version: str
    license: str
    category: str
    owasp_id: str | None = None
    sha256: str | None = None
    file: str | None = None
    fetch_at_ingest: bool = False
    attribution: str = ""
    section_rules: tuple[SectionRule, ...] = field(default_factory=tuple)
    skip_sections: tuple[str, ...] = field(default_factory=tuple)
    must_contain: tuple[str, ...] = field(default_factory=tuple)


# ---------- manifest ----------

def parse_manifest(data: dict) -> list[Source]:
    """Check the manifest and turn it into Source objects. Fails loudly."""
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise ValueError("Manifest must be an object with a 'sources' list")

    sources: list[Source] = []
    seen_urls: set[str] = set()
    for i, entry in enumerate(data["sources"]):
        label = entry.get("title") or f"entry {i}" if isinstance(entry, dict) else f"entry {i}"
        if not isinstance(entry, dict):
            raise ValueError(f"Manifest {label}: must be an object")
        for key in ("title", "url", "version", "license", "category"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise ValueError(f"Manifest '{label}': '{key}' is missing or empty")

        url = entry["url"]
        if not url.startswith("https://"):
            raise ValueError(f"Manifest '{label}': url must start with https://")
        if url in seen_urls:
            raise ValueError(f"Manifest '{label}': url appears twice: {url}")
        seen_urls.add(url)

        try:
            validate_category(entry["category"])
            rules = tuple(
                SectionRule(r["match"], r["category"], r.get("owasp_id"))
                for r in entry.get("section_categories", [])
            )
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"Manifest '{label}': {e}") from e

        sha256 = entry.get("sha256")
        if sha256 is not None and not (isinstance(sha256, str) and _SHA256.match(sha256)):
            raise ValueError(f"Manifest '{label}': sha256 must be 64 lowercase hex characters or null")

        file = entry.get("file")
        fetch = entry.get("fetch_at_ingest", False)
        if not isinstance(fetch, bool):
            raise ValueError(f"Manifest '{label}': fetch_at_ingest must be true or false")
        if bool(file) == fetch:
            raise ValueError(f"Manifest '{label}': needs exactly one of 'file' or 'fetch_at_ingest': true")
        if file:
            if not isinstance(file, str) or Path(file).is_absolute() or ".." in Path(file).parts:
                raise ValueError(f"Manifest '{label}': file must be a relative path inside kb/")
            if sha256 is None:
                raise ValueError(f"Manifest '{label}': a committed file needs a sha256")

        sources.append(Source(
            title=entry["title"].strip(),
            url=url,
            version=entry["version"].strip(),
            license=entry["license"].strip(),
            category=entry["category"],
            owasp_id=entry.get("owasp_id"),
            sha256=sha256,
            file=file,
            fetch_at_ingest=fetch,
            attribution=entry.get("attribution", ""),
            section_rules=rules,
            skip_sections=tuple(entry.get("skip_sections", [])),
            must_contain=tuple(entry.get("must_contain", [])),
        ))
    return sources


def load_manifest(kb_dir: Path = KB_DIR) -> list[Source]:
    path = kb_dir / MANIFEST_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"Manifest not found: {path}") from None
    except json.JSONDecodeError as e:
        raise ValueError(f"Manifest is not valid JSON: {e}") from e
    return parse_manifest(data)


# ---------- reading documents ----------

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_HIDDEN_STYLE = re.compile(r"(display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE)


class _HtmlToMarkdown(HTMLParser):
    """A small HTML to markdown converter for fetched web pages.

    Keeps headings and readable text, which is all the chunker needs.
    Scripts, styles and page furniture are dropped. So is anything a
    browser would not show (the hidden attribute, aria-hidden, inline
    display:none or visibility:hidden), because text a human reader
    cannot see is a classic place to hide instructions.

    Limit: hiding done through a CSS class or a stylesheet is not
    detected. The hash pin in the manifest is the real protection.
    """

    SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "header", "form", "head", "template", "iframe"}
    BLOCK = {"p", "div", "section", "article", "ul", "ol", "blockquote", "pre", "table", "tr", "figure"}
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.stack: list[tuple[str, bool]] = []  # (tag, hides its content)
        self.hidden = 0  # how many open elements hide their content

    @staticmethod
    def _hides(tag: str, attrs) -> bool:
        if tag in _HtmlToMarkdown.SKIP:
            return True
        for name, value in attrs:
            name = (name or "").lower()
            if name == "hidden":
                return True
            if name == "aria-hidden" and (value or "").strip().lower() == "true":
                return True
            if name == "style" and _HIDDEN_STYLE.search(value or ""):
                return True
        return False

    def handle_starttag(self, tag, attrs):
        if tag in self.VOID:
            if tag == "br" and not self.hidden:
                self.out.append("\n")
            return
        hides = self._hides(tag, attrs)
        self.stack.append((tag, hides))
        if hides:
            self.hidden += 1
        if self.hidden:
            return
        if re.fullmatch(r"h[1-6]", tag):
            self.out.append("\n\n" + "#" * int(tag[1]) + " ")
        elif tag == "li":
            self.out.append("\n- ")
        elif tag in self.BLOCK:
            self.out.append("\n\n")

    def handle_endtag(self, tag):
        if tag in self.VOID or not any(open_tag == tag for open_tag, _ in self.stack):
            return
        was_hidden = bool(self.hidden)
        # Close everything up to and including the matching tag. Real
        # pages often leave <p> or <li> open.
        while self.stack:
            open_tag, hides = self.stack.pop()
            if hides:
                self.hidden -= 1
            if open_tag == tag:
                break
        if not was_hidden and (re.fullmatch(r"h[1-6]", tag) or tag in self.BLOCK):
            self.out.append("\n\n")

    def handle_data(self, data):
        if not self.hidden:
            self.out.append(data)


def html_to_markdown(html: str) -> str:
    parser = _HtmlToMarkdown()
    parser.feed(html)
    parser.close()
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in "".join(parser.out).split("\n")]
    text = "\n".join(lines)
    # A heading must sit on one line, even if the HTML wrapped it.
    text = re.sub(r"^(#{1,6})\s*\n+(?=\S)", r"\1 ", text, flags=re.MULTILINE)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def looks_like_html(text: str) -> bool:
    head = text[:2000].lower()
    return "<!doctype html" in head or "<html" in head


def check_redirect(original_url: str, new_url: str) -> None:
    """Allow a redirect only if it stays on https and on the same host.

    The manifest names one host on purpose. A redirect to another host
    means we would ingest text from a place nobody reviewed, and an http
    hop means the text could be changed on the way.
    """
    old, new = urlsplit(original_url), urlsplit(new_url)
    if new.scheme != "https":
        raise SourceError(f"refusing redirect to a non-https url: {new_url}")
    if (new.hostname or "").lower() != (old.hostname or "").lower():
        raise SourceError(
            f"refusing redirect from {old.hostname} to another host: {new_url}. "
            "If the document really moved, review it and update the url in the manifest."
        )


class _SameHostHttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Checks every hop of a redirect chain, not just where it ends."""

    def __init__(self, original_url: str):
        self.original_url = original_url

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        check_redirect(self.original_url, target)
        return super().redirect_request(req, fp, code, msg, headers, target)


def fetch_url(url: str) -> bytes:
    """Download one document. Raises SourceError with a readable reason."""
    if not url.startswith("https://"):
        raise SourceError(f"refusing to fetch a non-https url: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "kb-ingest/1.0"})
    opener = urllib.request.build_opener(_SameHostHttpsRedirects(url))
    try:
        with opener.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            check_redirect(url, response.geturl())
            data = response.read(FETCH_MAX_BYTES + 1)
    except SourceError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        raise SourceError(f"could not download {url}: {e}") from e
    if len(data) > FETCH_MAX_BYTES:
        raise SourceError(f"download is larger than {FETCH_MAX_BYTES} bytes, refusing: {url}")
    if not data:
        raise SourceError(f"download was empty: {url}")
    return data


def read_source(source: Source, kb_dir: Path = KB_DIR, fetch=fetch_url) -> tuple[str, str]:
    """Return (markdown text, sha256) for one source.

    What gets hashed:
      - committed files and non-HTML downloads: the raw bytes, so the
        hash can be checked with sha256sum.
      - HTML pages: the text after conversion to markdown. Raw HTML often
        changes on every request (tokens, timestamps, ad markup) while
        the article stays the same, so a raw hash could never be pinned.
    """
    if source.fetch_at_ingest:
        raw = fetch(source.url)
    else:
        path = kb_dir / source.file
        try:
            raw = path.read_bytes()
        except OSError as e:
            raise SourceError(f"cannot read {path}: {e}") from e

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SourceError(f"document is not valid UTF-8: {e}") from e

    if looks_like_html(text):
        text = html_to_markdown(text)
        digest = sha256_hex(text.encode("utf-8"))
    else:
        digest = sha256_hex(raw)

    if source.sha256 is not None and digest != source.sha256:
        raise SourceError(
            f"sha256 mismatch. Manifest says {source.sha256}, document is {digest}. "
            "The document changed. If that is expected, review it and update the manifest."
        )

    # A cheap check that we got the article and not an error page, a
    # login wall or a "this page has moved" notice.
    for phrase in source.must_contain:
        if phrase.lower() not in text.lower():
            raise SourceError(
                f"document does not contain the expected text '{phrase}'. "
                "It may be an error page or the page may have moved."
            )
    return text, digest


def build_chunks(source: Source, text: str) -> list[Chunk]:
    return chunk_markdown(
        text,
        source_url=source.url,
        category=source.category,
        owasp_id=source.owasp_id,
        section_rules=list(source.section_rules),
        skip_sections=list(source.skip_sections),
    )


# ---------- database ----------

ChunkRow = tuple[str, str, str | None, str]  # section, category, owasp_id, content


@dataclass(frozen=True)
class Stored:
    """What the database currently holds for one source."""

    sha256: str
    title: str
    version: str
    chunks: tuple[ChunkRow, ...]


def chunk_rows(chunks: list[Chunk]) -> tuple[ChunkRow, ...]:
    return tuple((c.section, c.category, c.owasp_id, c.content) for c in chunks)


def load_stored(conn, url: str) -> Stored | None:
    with conn.cursor() as cur:
        cur.execute("SELECT id, sha256, title, version FROM sources WHERE url = %s", (url,))
        row = cur.fetchone()
        if row is None:
            return None
        cur.execute(
            "SELECT section, category, owasp_id, content FROM chunks WHERE source_id = %s ORDER BY id",
            (row[0],),
        )
        rows = tuple(tuple(r) for r in cur.fetchall())
    return Stored(sha256=row[1], title=row[2], version=row[3], chunks=rows)


def decide_action(stored: Stored | None, source: Source, sha256: str, chunks: list[Chunk], force: bool = False) -> str:
    """What to do with a source: 'add', 'update' or 'skip'.

    Skip only when the database already holds exactly what this run
    would write. Comparing the chunks themselves (not just the document
    hash) means a manifest edit, such as a new category or a new
    skip_sections entry, and a change to the chunker are both picked up
    even though the document is byte for byte the same.
    """
    if stored is None:
        return "add"
    same = (
        stored.sha256 == sha256
        and stored.title == source.title
        and stored.version == source.version
        and stored.chunks == chunk_rows(chunks)
    )
    return "skip" if same and not force else "update"


def check_unpinned_change(source: Source, stored: Stored | None, sha256: str, accept_changed: bool = False) -> None:
    """Refuse to quietly replace a document whose hash nobody reviewed.

    A pinned source is already checked against the manifest. An unpinned
    one has only the hash from the last ingest to go by. If the page now
    hashes differently, a person has to look at it first.
    """
    if source.sha256 is not None or stored is None or stored.sha256 == sha256 or accept_changed:
        return
    raise SourceError(
        f"the document changed since the last ingest and is not pinned. Stored sha256 {stored.sha256}, "
        f"now {sha256}. Old chunks were kept. Review the page, then either set this sha256 in "
        "kb/sources.json or run ingest again with --accept-changed."
    )


def to_pgvector(vector: list[float]) -> str:
    """pgvector's text format, for example '[0.1,0.2]'. Passed as a parameter."""
    return "[" + ",".join(repr(float(x)) for x in vector) + "]"


def plan_source(conn, source: Source, text: str, sha256: str, force: bool = False,
                accept_changed: bool = False) -> tuple[str, list[Chunk]]:
    """Decide what to do with one source. Reads the database, writes nothing."""
    stored = load_stored(conn, source.url)
    check_unpinned_change(source, stored, sha256, accept_changed)
    chunks = build_chunks(source, text)
    if not chunks:
        raise SourceError("document produced no chunks, keeping what is in the database")
    return decide_action(stored, source, sha256, chunks, force), chunks


def write_source(conn, source: Source, sha256: str, chunks: list[Chunk], embedder: Embedder) -> None:
    """Replace one source and its chunks in a single transaction.

    Embedding happens before the transaction starts, so a failure there
    leaves the old chunks in place.
    """
    vectors = embedder.embed([embedding_text(c) for c in chunks])
    check_vectors(vectors, len(chunks))

    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO sources (title, url, version, sha256) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (url) DO UPDATE SET title = EXCLUDED.title, version = EXCLUDED.version, "
                "sha256 = EXCLUDED.sha256, ingested_at = now() "
                "RETURNING id",
                (source.title, source.url, source.version, sha256),
            )
            source_id = cur.fetchone()[0]
            cur.execute("DELETE FROM chunks WHERE source_id = %s", (source_id,))
            cur.executemany(
                "INSERT INTO chunks (source_id, section, category, owasp_id, content, embedding) "
                "VALUES (%s, %s, %s, %s, %s, %s::vector)",
                [
                    (source_id, c.section, c.category, c.owasp_id, c.content, to_pgvector(v))
                    for c, v in zip(chunks, vectors)
                ],
            )


def ingest_source(conn, source: Source, text: str, sha256: str, embedder: Embedder, force: bool = False,
                  accept_changed: bool = False) -> tuple[str, int]:
    """Plan and write one source. Returns (action, number of chunks written)."""
    action, chunks = plan_source(conn, source, text, sha256, force, accept_changed)
    if action == "skip":
        return action, 0
    write_source(conn, source, sha256, chunks, embedder)
    return action, len(chunks)


def find_orphans(conn, sources: list[Source]) -> list[str]:
    """URLs that are in the database but no longer in the manifest."""
    known = {s.url for s in sources}
    with conn.cursor() as cur:
        cur.execute("SELECT url FROM sources ORDER BY url")
        return [row[0] for row in cur.fetchall() if row[0] not in known]


def prune_orphans(conn, urls: list[str]) -> None:
    with conn.transaction():
        with conn.cursor() as cur:
            for url in urls:
                # Chunks go with it through ON DELETE CASCADE.
                cur.execute("DELETE FROM sources WHERE url = %s", (url,))


def run(conn, sources: list[Source], embedder: Embedder | None = None, kb_dir: Path = KB_DIR,
        fetch=fetch_url, force: bool = False, prune: bool = False, accept_changed: bool = False,
        out=print) -> int:
    """Ingest every source. Returns the number of sources that failed.

    If no embedder is given, the real model is loaded, but only once a
    source actually needs embedding. A run where nothing changed stays fast.
    """
    failed = 0
    for source in sources:
        try:
            text, digest = read_source(source, kb_dir, fetch)
            action, chunks = plan_source(conn, source, text, digest, force, accept_changed)
            if action == "skip":
                out(f"  unchanged  {source.title}")
                continue
            if embedder is None:
                out("  loading embedding model (first run downloads it)...")
                embedder = get_embedder()
            write_source(conn, source, digest, chunks, embedder)
            out(f"  {'added' if action == 'add' else 'updated':<9}  {source.title} ({len(chunks)} chunks)")
            if source.sha256 is None:
                out(f"             not pinned in the manifest. sha256 seen today: {digest}")
                out("             Review the stored text, then set that sha256 in kb/sources.json.")
        except SourceError as e:
            failed += 1
            out(f"  FAILED     {source.title}: {e}")
            if source.fetch_at_ingest:
                out("             This source is downloaded at ingest and is not stored in the repo.")
                out("             Other sources are not affected.")

    orphans = find_orphans(conn, sources)
    if orphans and prune:
        prune_orphans(conn, orphans)
        for url in orphans:
            out(f"  pruned     {url}")
    elif orphans:
        for url in orphans:
            out(f"  not in manifest (kept, use --prune to delete): {url}")
    return failed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Load the knowledge base into PostgreSQL.")
    parser.add_argument("--force", action="store_true", help="rebuild every source, even if unchanged")
    parser.add_argument("--prune", action="store_true", help="delete sources that are no longer in the manifest")
    parser.add_argument("--accept-changed", action="store_true",
                        help="accept a changed document for sources with no sha256 pin (review the page first)")
    args = parser.parse_args(argv)

    try:
        sources = load_manifest()
    except ValueError as e:
        print(f"Manifest problem: {e}")
        return 1

    # Imported here so the rest of this module works without psycopg installed.
    from auditor.rag.db import connect

    try:
        conn = connect()
    except Exception as e:
        print(f"Could not connect: {e}")
        print("Is the container running? Try: docker compose up -d")
        return 1

    # With autocommit on, each `with conn.transaction()` block is a real
    # transaction of its own: one per source, committed as soon as it is done.
    # Without it, psycopg would wrap the whole run in one big transaction.
    conn.autocommit = True

    print(f"Ingesting {len(sources)} sources from {KB_DIR / MANIFEST_NAME}")
    try:
        failed = run(conn, sources, force=args.force, prune=args.prune, accept_changed=args.accept_changed)
    finally:
        conn.close()

    if failed:
        print(f"Done, but {failed} source(s) failed. See above.")
        return 1
    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
