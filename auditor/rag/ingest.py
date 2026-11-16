"""
Loads the knowledge base (kb/sources.json) into PostgreSQL.

Run from the project root, with the database up:
    python -m auditor.rag.ingest            # load new and changed sources
    python -m auditor.rag.ingest --force    # rebuild every source
    python -m auditor.rag.ingest --prune    # also delete sources no longer in the manifest

Safe to run again and again. For each source it compares the SHA-256 of
the document with the one stored in the database:
  - same hash    -> skipped, nothing is touched
  - new source   -> chunked, embedded, inserted
  - changed hash -> old chunks deleted and new ones inserted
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


class _HtmlToMarkdown(HTMLParser):
    """A small HTML to markdown converter for fetched web pages.

    Keeps headings and readable text, which is all the chunker needs.
    Scripts, styles and page furniture are dropped.
    """

    SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "header", "form", "head", "template", "iframe"}
    BLOCK = {"p", "div", "section", "article", "ul", "ol", "blockquote", "pre", "table", "tr", "br", "figure"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip_depth += 1
        elif self.skip_depth:
            return
        elif re.fullmatch(r"h[1-6]", tag):
            self.out.append("\n\n" + "#" * int(tag[1]) + " ")
        elif tag == "li":
            self.out.append("\n- ")
        elif tag in self.BLOCK:
            self.out.append("\n\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip_depth = max(0, self.skip_depth - 1)
        elif self.skip_depth:
            return
        elif re.fullmatch(r"h[1-6]", tag) or tag in self.BLOCK:
            self.out.append("\n\n")

    def handle_data(self, data):
        if not self.skip_depth:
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


def fetch_url(url: str) -> bytes:
    """Download one document. Raises SourceError with a readable reason."""
    if not url.startswith("https://"):
        raise SourceError(f"refusing to fetch a non-https url: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "kb-ingest/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            if not response.geturl().startswith("https://"):
                raise SourceError(f"redirected to a non-https url: {response.geturl()}")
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
    """Return (markdown text, sha256 of the raw bytes) for one source.

    The hash is always taken from the raw bytes, before any cleaning, so
    it can be checked against the file or the download with sha256sum.
    """
    if source.fetch_at_ingest:
        raw = fetch(source.url)
    else:
        path = kb_dir / source.file
        try:
            raw = path.read_bytes()
        except OSError as e:
            raise SourceError(f"cannot read {path}: {e}") from e

    digest = sha256_hex(raw)
    if source.sha256 is not None and digest != source.sha256:
        raise SourceError(
            f"sha256 mismatch. Manifest says {source.sha256}, document is {digest}. "
            "The document changed. If that is expected, review it and update the manifest."
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise SourceError(f"document is not valid UTF-8: {e}") from e
    if looks_like_html(text):
        text = html_to_markdown(text)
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

def decide_action(stored_sha256: str | None, new_sha256: str, force: bool = False) -> str:
    """What to do with a source: 'add', 'update' or 'skip'."""
    if stored_sha256 is None:
        return "add"
    if stored_sha256 != new_sha256 or force:
        return "update"
    return "skip"


def to_pgvector(vector: list[float]) -> str:
    """pgvector's text format, for example '[0.1,0.2]'. Passed as a parameter."""
    return "[" + ",".join(repr(float(x)) for x in vector) + "]"


def stored_sha256(conn, url: str) -> str | None:
    with conn.cursor() as cur:
        cur.execute("SELECT sha256 FROM sources WHERE url = %s", (url,))
        row = cur.fetchone()
    return row[0] if row else None


def ingest_source(conn, source: Source, text: str, sha256: str, embedder: Embedder, force: bool = False) -> tuple[str, int]:
    """Write one source and its chunks. Returns (action, number of chunks).

    Chunking and embedding happen before anything is written, so a
    failure there leaves the old chunks in place.
    """
    action = decide_action(stored_sha256(conn, source.url), sha256, force)
    if action == "skip":
        return action, 0

    chunks = build_chunks(source, text)
    if not chunks:
        raise SourceError("document produced no chunks, keeping what is in the database")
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
        fetch=fetch_url, force: bool = False, prune: bool = False, out=print) -> int:
    """Ingest every source. Returns the number of sources that failed.

    If no embedder is given, the real model is loaded, but only once a
    source actually needs embedding. A run where nothing changed stays fast.
    """
    failed = 0
    for source in sources:
        try:
            text, digest = read_source(source, kb_dir, fetch)
            if decide_action(stored_sha256(conn, source.url), digest, force) == "skip":
                out(f"  unchanged  {source.title}")
                continue
            if embedder is None:
                out("  loading embedding model (first run downloads it)...")
                embedder = get_embedder()
            action, count = ingest_source(conn, source, text, digest, embedder, force)
            out(f"  {'added' if action == 'add' else 'updated':<9}  {source.title} ({count} chunks)")
            if source.sha256 is None:
                out(f"             not pinned in the manifest. sha256 seen today: {digest}")
        except SourceError as e:
            failed += 1
            out(f"  FAILED     {source.title}: {e}")
            if source.fetch_at_ingest:
                out("             This source is downloaded at ingest and is not stored in the repo.")
                out("             Check your network and run ingest again. Other sources are not affected.")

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
        failed = run(conn, sources, force=args.force, prune=args.prune)
    finally:
        conn.close()

    if failed:
        print(f"Done, but {failed} source(s) failed. See above.")
        return 1
    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
