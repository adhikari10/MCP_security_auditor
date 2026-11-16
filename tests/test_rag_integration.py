"""
Checks that the two halves of the RAG layer fit together, without a
database or the embedding model.

The knowledge base side (chunker, manifest, ingest) and the retrieval
side (routing, eval set, SQL) were built separately. These tests run the
real chunker over the real kb/ files and check the retrieval side against
what comes out, so a change on one side that breaks the other fails here.
"""

import re
from pathlib import Path

from auditor.rag import chunker, retrieve
from auditor.rag.evaluate import DEFAULT_EVAL_SET, LOOSE_LIMIT, check_expectations, load_eval_set
from auditor.rag.ingest import build_chunks, load_manifest, read_source

ROOT = Path(__file__).resolve().parent.parent


def committed_rows():
    """(title, url, section, owasp_id, content, category) for every committed chunk."""
    rows = []
    for source in load_manifest():
        if source.fetch_at_ingest:
            continue
        text, _ = read_source(source)
        for c in build_chunks(source, text):
            rows.append((source.title, source.url, c.section, c.owasp_id, c.content, c.category))
    return rows


def test_categories_are_the_same_in_code_and_schema():
    sql = (ROOT / "db" / "init.sql").read_text(encoding="utf-8")
    block = re.search(r"category\s+TEXT NOT NULL CHECK \(category IN \((.*?)\)\)", sql, re.DOTALL)
    assert block, "could not find the category CHECK in db/init.sql"
    in_schema = set(re.findall(r"'([a-z_]+)'", block.group(1)))
    assert set(chunker.ALLOWED_CATEGORIES) == in_schema
    assert retrieve.ALLOWED_CATEGORIES == chunker.ALLOWED_CATEGORIES


def test_every_routed_category_has_committed_chunks():
    # A rule routed to a category with no chunks could never get an explanation.
    categories = {row[5] for row in committed_rows()}
    for rule_id, category in retrieve.ROUTING.items():
        assert category in categories, f"{rule_id} routes to '{category}', which has no committed chunks"


def test_eval_expectations_resolve_against_the_real_chunks():
    queries = load_eval_set(DEFAULT_EVAL_SET)["queries"]
    # Questions about the Invariant Labs post can only resolve after a real
    # ingest, because that post is downloaded and never committed.
    offline = [q for q in queries if not q.get("needs_source")]
    assert len(offline) >= 15
    unresolved, loose = check_expectations(committed_rows(), offline)
    assert unresolved == []
    assert loose == [], f"questions accepting more than {LOOSE_LIMIT} chunks: {loose}"


def test_each_expected_answer_sits_in_its_question_category():
    # With routing on, a question only searches its own category. An expected
    # answer tagged with another category would be a guaranteed miss.
    from auditor.rag.evaluate import matches

    rows = committed_rows()
    for q in load_eval_set(DEFAULT_EVAL_SET)["queries"]:
        if q.get("needs_source"):
            continue
        hits = [row for e in q["expected"] for row in rows if matches(e, *row[:5])]
        assert any(row[5] == q["category"] for row in hits), q["id"]
