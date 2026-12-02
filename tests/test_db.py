"""
Database tests. Skipped automatically if the database isn't running,
so the rest of the test suite still works without Docker.

Each test runs inside a transaction that is rolled back,
so nothing is left behind in your database.
"""

import pytest

from auditor.rag.db import check_setup, connect

try:
    _probe = connect()
    _probe.close()
    DB_AVAILABLE = True
except Exception:
    DB_AVAILABLE = False

pytestmark = pytest.mark.skipif(not DB_AVAILABLE, reason="database not running (docker compose up -d)")


@pytest.fixture
def conn():
    connection = connect()
    yield connection
    connection.rollback()
    connection.close()


def vec(first: float) -> str:
    """A 384-number test vector in pgvector's text format."""
    return "[" + ",".join([str(first)] + ["0"] * 383) + "]"


def add_chunk(cur, source_id, section, category, content, embedding):
    cur.execute(
        "INSERT INTO chunks (source_id, section, category, content, embedding) "
        "VALUES (%s, %s, %s, %s, %s::vector) RETURNING id",
        (source_id, section, category, content, embedding),
    )
    return cur.fetchone()[0]


def test_schema_is_ready(conn):
    assert check_setup(conn) == []


def test_vector_and_keyword_search_work(conn):
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO sources (title, url, version, sha256) "
            "VALUES ('Test doc', 'https://example.test/doc', 'v1', 'abc') RETURNING id"
        )
        source_id = cur.fetchone()[0]
        near = add_chunk(cur, source_id, "Tool poisoning", "tool_poisoning",
                         "Hidden instructions in tool descriptions", vec(1.0))
        add_chunk(cur, source_id, "Secrets", "secrets_exposure",
                  "API keys stored in plain text", vec(-1.0))

        # Vector search: closest by cosine distance
        cur.execute(
            "SELECT id FROM chunks WHERE source_id = %s "
            "ORDER BY embedding <=> %s::vector LIMIT 1",
            (source_id, vec(1.0)),
        )
        assert cur.fetchone()[0] == near

        # Keyword search through the generated tsv column ("instructions" matches "instruction")
        cur.execute(
            "SELECT id FROM chunks WHERE source_id = %s "
            "AND tsv @@ plainto_tsquery('english', 'instruction')",
            (source_id,),
        )
        assert [r[0] for r in cur.fetchall()] == [near]


def test_unknown_category_is_rejected(conn):
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO sources (title, url, version, sha256) "
            "VALUES ('Test doc', 'https://example.test/doc2', 'v1', 'abc') RETURNING id"
        )
        source_id = cur.fetchone()[0]
        with pytest.raises(Exception):
            add_chunk(cur, source_id, "Typo", "tool_poisonning", "text", vec(1.0))
