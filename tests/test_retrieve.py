"""
Tests for retrieval. The fusion, routing, query building and gate are
pure functions, so most of this runs with no database.

The last test runs real SQL and is skipped when the database isn't
running, the same way tests/test_db.py is.
"""

import inspect

import pytest

from auditor.rag import retrieve as r
from auditor.rag.retrieve import (
    RRF_K,
    apply_gate,
    build_query,
    category_for,
    keyword_terms,
    retrieve,
    retrieve_for_rules,
    rrf_fuse,
)
from tests.rag_fakes import FakeConn, FakeEmbedder, chunk


# ---------- routing ----------

def test_routing_table():
    assert category_for("MCP-R001") == "excessive_agency"
    assert category_for("MCP-R002") == "excessive_agency"
    assert category_for("MCP-R003") == "tool_poisoning"
    assert category_for("MCP-L001") == "tool_poisoning"
    assert category_for("MCP-R004") == "secrets_exposure"


def test_unknown_rule_goes_to_general():
    assert category_for("MCP-R999") == "general"


def test_every_route_is_an_allowed_category_with_a_template():
    for rule_id, category in r.ROUTING.items():
        assert category in r.ALLOWED_CATEGORIES
        assert rule_id in r.RULE_QUERIES
    assert set(r.CATEGORY_QUERIES) == set(r.ALLOWED_CATEGORIES)
    assert r.CATEGORY_OWASP["tool_poisoning"] == "LLM01"
    assert r.CATEGORY_OWASP["secrets_exposure"] == "LLM02"
    assert r.CATEGORY_OWASP["excessive_agency"] == "LLM06"


# ---------- query templates ----------

def test_query_comes_from_templates_only():
    query = build_query(["MCP-R003", "MCP-L001"], "tool_poisoning")
    assert r.RULE_QUERIES["MCP-R003"] in query
    assert r.RULE_QUERIES["MCP-L001"] in query
    # Same input in a different order gives the same query.
    assert query == build_query(["MCP-L001", "MCP-R003", "MCP-R003"], "tool_poisoning")


def test_unknown_rule_falls_back_to_category_template():
    assert build_query(["MCP-R999"], "general") == r.CATEGORY_QUERIES["general"]


def test_no_way_to_pass_free_text_into_the_search():
    # The protection is the signature itself. If someone adds a "query" or
    # "description" parameter later, this test makes them think about it.
    assert list(inspect.signature(build_query).parameters) == ["rule_ids", "category"]
    params = list(inspect.signature(retrieve_for_rules).parameters)
    assert params == ["conn", "embedder", "rule_ids", "category", "top_k", "min_similarity"]


# ---------- fusion ----------

def test_rrf_scores():
    fused = dict(rrf_fuse([[10, 20, 30], [20, 40]]))
    assert fused[10] == pytest.approx(1 / 61)
    assert fused[20] == pytest.approx(1 / 62 + 1 / 61)  # found by both searches
    assert fused[30] == pytest.approx(1 / 63)
    assert fused[40] == pytest.approx(1 / 62)
    assert RRF_K == 60


def test_rrf_order_and_ties():
    fused = rrf_fuse([[10, 20, 30], [20, 40]])
    # 20 is in both lists so it wins. 10 beats 40 (rank 1 vs rank 2).
    assert [chunk_id for chunk_id, _ in fused] == [20, 10, 40, 30]
    # Equal scores: lower id first, so the order never changes between runs.
    assert [chunk_id for chunk_id, _ in rrf_fuse([[7], [3]])] == [3, 7]


def test_rrf_single_list_keeps_its_order():
    assert [chunk_id for chunk_id, _ in rrf_fuse([[5, 1, 9]])] == [5, 1, 9]


def test_rrf_empty_and_duplicates():
    assert rrf_fuse([]) == []
    assert rrf_fuse([[], []]) == []
    # A list that repeats an id only votes for it once.
    assert dict(rrf_fuse([[4, 4]]))[4] == pytest.approx(1 / 61)


# ---------- gate ----------

def test_gate_drops_low_similarity():
    chunks = [chunk(1, 0.80), chunk(2, 0.29), chunk(3, 0.30)]
    assert [c.chunk_id for c in apply_gate(chunks, 0.30)] == [1, 3]


def test_gate_can_remove_everything():
    assert apply_gate([chunk(1, 0.1), chunk(2, 0.2)], 0.5) == []


def test_gate_fails_closed_without_similarity():
    assert apply_gate([chunk(1, None)], 0.0) == []


def test_gate_off_when_threshold_is_none():
    chunks = [chunk(1, 0.01), chunk(2, None)]
    assert apply_gate(chunks, None) == chunks


def test_threshold_from_env(monkeypatch):
    monkeypatch.setenv("RAG_MIN_SIMILARITY", "0.55")
    assert r.min_similarity_from_env() == 0.55
    monkeypatch.setenv("RAG_MIN_SIMILARITY", "not a number")
    assert r.min_similarity_from_env() == r.DEFAULT_MIN_SIMILARITY
    monkeypatch.delenv("RAG_MIN_SIMILARITY")
    assert r.min_similarity_from_env() == r.DEFAULT_MIN_SIMILARITY


# ---------- keyword terms ----------

def test_keyword_terms_are_plain_words():
    terms = keyword_terms("Tool-poisoning & 'injection' | !attack:* tool to")
    assert terms == ["tool", "poisoning", "injection", "attack"]
    assert keyword_terms("& | !") == []


# ---------- retrieve() with a fake connection ----------

def test_hybrid_fuses_both_searches():
    conn = FakeConn(vector_ids=[1, 2, 3], keyword_ids=[3, 4])
    chunks = retrieve(conn, FakeEmbedder(), "prompt injection", top_k=10)
    # 2 and 4 are both ranked second in one list, so they tie and the lower id goes first.
    assert [c.chunk_id for c in chunks] == [3, 1, 2, 4]
    assert chunks[0].score == pytest.approx(1 / 63 + 1 / 61)
    assert chunks[0].source_title == "Doc 3"
    assert chunks[0].similarity == 0.9


def test_vector_and_keyword_modes_use_one_search_each():
    conn = FakeConn(vector_ids=[1, 2], keyword_ids=[9])
    assert [c.chunk_id for c in retrieve(conn, FakeEmbedder(), "x injection", mode="vector")] == [1, 2]
    assert not any("to_tsquery" in sql for sql, _ in conn.executed)

    conn = FakeConn(vector_ids=[1, 2], keyword_ids=[9])
    assert [c.chunk_id for c in retrieve(conn, None, "x injection", mode="keyword")] == [9]
    assert not any("ORDER BY c.embedding" in sql for sql, _ in conn.executed)


def test_top_k_is_applied_after_the_gate():
    conn = FakeConn(vector_ids=[1, 2, 3], similarities={1: 0.1, 2: 0.8, 3: 0.7})
    chunks = retrieve(conn, FakeEmbedder(), "anything", mode="vector", top_k=2, min_similarity=0.5)
    assert [c.chunk_id for c in chunks] == [2, 3]


def test_values_travel_as_parameters_not_inside_the_sql():
    conn = FakeConn(vector_ids=[1], keyword_ids=[1])
    retrieve(conn, FakeEmbedder(), "marker_word injection", category="tool_poisoning")
    for sql, params in conn.executed:
        assert "marker_word" not in sql
        assert "tool_poisoning" not in sql
        assert isinstance(params, dict)
    searches = [params for sql, params in conn.executed if "category" in params]
    assert len(searches) == 2
    assert all(p["category"] == "tool_poisoning" for p in searches)


def test_no_routing_means_no_category_filter():
    conn = FakeConn(vector_ids=[1], keyword_ids=[1])
    retrieve(conn, FakeEmbedder(), "injection", category=None)
    assert all(p["category"] is None for _, p in conn.executed if "category" in p)


def test_bad_arguments_are_rejected():
    conn = FakeConn()
    with pytest.raises(ValueError):
        retrieve(conn, FakeEmbedder(), "x", mode="magic")
    with pytest.raises(ValueError):
        retrieve(conn, FakeEmbedder(), "x", category="tool_poisonning")
    with pytest.raises(ValueError):
        retrieve(conn, None, "x", mode="hybrid")


def test_retrieve_for_rules_embeds_our_template():
    conn, embedder = FakeConn(vector_ids=[1], keyword_ids=[1]), FakeEmbedder()
    chunks = retrieve_for_rules(conn, embedder, ["MCP-R004"], "secrets_exposure", min_similarity=0.5)
    assert embedder.texts == [r.RULE_QUERIES["MCP-R004"]]
    assert [c.chunk_id for c in chunks] == [1]


# ---------- real SQL, only when the database is running ----------

def _db_available():
    try:
        from auditor.rag.db import connect
        connect().close()
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _db_available(), reason="database not running (docker compose up -d)")
def test_retrieve_against_real_database():
    from auditor.rag.db import connect

    def vec(first, second):
        return "[" + ",".join([str(first), str(second)] + ["0"] * 382) + "]"

    conn = connect()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO sources (title, url, version, sha256) "
                "VALUES ('Retrieve test doc', 'https://example.test/retrieve-test', 'v1', 'abc') RETURNING id"
            )
            source_id = cur.fetchone()[0]
            ids = []
            for section, category, content, embedding in [
                ("Zebrafication basics", "tool_poisoning", "zebrafication hides instructions", vec(1, 0)),
                ("Unrelated", "tool_poisoning", "nothing to see here", vec(0, 1)),
                ("Zebrafication of keys", "secrets_exposure", "zebrafication of api keys", vec(1, 0)),
            ]:
                cur.execute(
                    "INSERT INTO chunks (source_id, section, category, content, embedding) "
                    "VALUES (%s, %s, %s, %s, %s::vector) RETURNING id",
                    (source_id, section, category, content, embedding),
                )
                ids.append(cur.fetchone()[0])

        # The fake embedder returns [1, 0, 0, ...], the same direction as chunks 1 and 3.
        chunks = retrieve(conn, FakeEmbedder(), "zebrafication", category="tool_poisoning",
                          top_k=5, min_similarity=0.5)
        assert [c.chunk_id for c in chunks] == [ids[0]]  # routed, gated, found by both searches
        assert chunks[0].source_title == "Retrieve test doc"
        assert chunks[0].similarity == pytest.approx(1.0)
        assert chunks[0].score == pytest.approx(2 / 61)

        keyword_only = retrieve(conn, None, "zebrafication", mode="keyword", top_k=50)
        assert {ids[0], ids[2]} <= {c.chunk_id for c in keyword_only}
        assert ids[1] not in {c.chunk_id for c in keyword_only}
    finally:
        conn.rollback()  # leave nothing behind
        conn.close()
