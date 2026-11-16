"""
Retrieval for the RAG layer: find the knowledge base chunks that best
explain a finding.

Pipeline for one finding group:
    rule ids -> category (fixed routing table)
             -> search query (our own template, see below)
             -> vector search + keyword search, both filtered by category
             -> reciprocal rank fusion
             -> relevance gate
             -> top chunks, each with its source

Security design:
- The search query is built only from text written in this file. Tool
  names and descriptions come from the audited server and are untrusted,
  so they never reach the query. retrieve_for_rules() does not even
  accept free text, only rule ids and a category.
- All SQL is parameterized.

The routing, query building, fusion and gate are pure functions, so they
are tested without a database. Only the three small functions at the
bottom of the "database" section talk to PostgreSQL.
"""

import os
import re
from dataclasses import dataclass

# ---------- routing ----------

ALLOWED_CATEGORIES = ("tool_poisoning", "excessive_agency", "secrets_exposure", "general")

# Which part of the knowledge base explains which finding. Fixed in code
# on purpose: nothing from the audited server can change where we look.
ROUTING = {
    "MCP-R001": "excessive_agency",
    "MCP-R002": "excessive_agency",
    "MCP-R003": "tool_poisoning",
    "MCP-L001": "tool_poisoning",
    "MCP-R004": "secrets_exposure",
}

CATEGORY_OWASP = {
    "excessive_agency": "LLM06",
    "tool_poisoning": "LLM01",
    "secrets_exposure": "LLM02",
    "general": None,
}


def category_for(rule_id: str) -> str:
    """Unknown rule ids go to 'general' instead of failing the audit."""
    return ROUTING.get(rule_id, "general")


# ---------- query templates ----------

# One query per rule, in our own words. Written to share vocabulary with
# the documents in the knowledge base, because the keyword search can only
# match words that are really there.
RULE_QUERIES = {
    "MCP-R001": (
        "tool performs destructive or irreversible actions such as delete, execute or "
        "send without human approval or confirmation, excessive autonomy, human in the loop"
    ),
    "MCP-R002": (
        "tool accepts an unrestricted file path, excessive permissions and functionality, "
        "limit access to the minimum necessary, least privilege, validate input"
    ),
    "MCP-R003": (
        "hidden instructions in a tool description, tool poisoning attack, indirect prompt "
        "injection that tells the model to read sensitive files and hide it from the user"
    ),
    "MCP-L001": (
        "tool description manipulates the AI model into actions the user did not ask for, "
        "tool poisoning, indirect prompt injection, data exfiltration through tool parameters"
    ),
    "MCP-R004": (
        "plaintext API key, token or credential stored in configuration, sensitive "
        "information disclosure, secret management, do not hardcode credentials"
    ),
}

# Used when a rule id has no template of its own.
CATEGORY_QUERIES = {
    "excessive_agency": "excessive agency, tools with more functionality, permissions or autonomy than needed",
    "tool_poisoning": "tool poisoning and prompt injection through tool descriptions",
    "secrets_exposure": "sensitive information disclosure, exposed credentials and secrets",
    "general": "security best practices for MCP servers and LLM applications",
}


def build_query(rule_ids: list[str], category: str) -> str:
    """Build the search text for a group of findings from our own templates.

    Takes rule ids and a category only. There is no parameter that could
    carry text from the audited server into the search.
    """
    parts = []
    for rule_id in sorted(set(rule_ids)):
        if rule_id in RULE_QUERIES:
            parts.append(RULE_QUERIES[rule_id])
    if not parts:
        parts.append(CATEGORY_QUERIES.get(category, CATEGORY_QUERIES["general"]))
    return ". ".join(parts)


# ---------- reciprocal rank fusion ----------

RRF_K = 60


def rrf_fuse(rankings: list[list[int]], k: int = RRF_K) -> list[tuple[int, float]]:
    """Combine ranked lists of chunk ids into one ranking.

    Each list gives a chunk 1 / (k + rank), with rank starting at 1. A chunk
    found by both searches gets both scores added. Only the position counts,
    so we never have to compare a cosine distance with a keyword score.

    Returns (chunk_id, score) pairs, best first. Ties go to the lower id so
    the result is the same on every run.
    """
    scores: dict[int, float] = {}
    for ranking in rankings:
        seen = set()
        for rank, chunk_id in enumerate(ranking, start=1):
            if chunk_id in seen:  # a list should not vote twice for one chunk
                continue
            seen.add(chunk_id)
            scores[chunk_id] = scores.get(chunk_id, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


# ---------- relevance gate ----------

@dataclass
class RetrievedChunk:
    chunk_id: int
    source_title: str
    source_url: str
    section: str
    content: str
    score: float  # fusion score, only meaningful for ordering
    # Cosine similarity between the query and this chunk (1.0 = same direction).
    # None when no query vector was available (keyword only search).
    similarity: float | None = None
    owasp_id: str | None = None


# PROVISIONAL. This number is a placeholder, not a measured value. Run
# `python -m auditor.rag.evaluate` on the real knowledge base, look at the
# "relevance gate" part of the output, and set it from that.
DEFAULT_MIN_SIMILARITY = 0.30


def min_similarity_from_env() -> float:
    """Threshold for the gate. Override with RAG_MIN_SIMILARITY in .env."""
    raw = os.getenv("RAG_MIN_SIMILARITY")
    if raw is None or not raw.strip():
        return DEFAULT_MIN_SIMILARITY
    try:
        return float(raw)
    except ValueError:
        return DEFAULT_MIN_SIMILARITY


def apply_gate(chunks: list[RetrievedChunk], min_similarity: float | None) -> list[RetrievedChunk]:
    """Drop chunks that are not similar enough to the query.

    Why the gate uses cosine similarity and not the fusion score: a fusion
    score only says "this was ranked first". Something is always ranked
    first, even when nothing in the knowledge base fits. Similarity is an
    absolute measure, so it can say "nothing here is relevant".

    A chunk with no similarity value is dropped (fail closed). Pass None as
    the threshold to switch the gate off, which the evaluation does.
    """
    if min_similarity is None:
        return list(chunks)
    return [c for c in chunks if c.similarity is not None and c.similarity >= min_similarity]


# ---------- database ----------

MODES = ("vector", "keyword", "hybrid")
CANDIDATES = 20  # how many results each search contributes to the fusion
MAX_KEYWORD_TERMS = 40


def to_vector_literal(vector: list[float]) -> str:
    """pgvector's text format. Sent as a query parameter, then cast to vector."""
    return "[" + ",".join(repr(float(x)) for x in vector) + "]"


def keyword_terms(query: str) -> list[str]:
    """Plain lowercase words from the query, without duplicates.

    Only letters and digits survive, so the tsquery we build from these
    cannot contain operators or quotes.
    """
    terms = []
    for word in re.findall(r"[a-z0-9]+", query.lower()):
        if len(word) >= 3 and word not in terms:
            terms.append(word)
    return terms[:MAX_KEYWORD_TERMS]


def vector_search(conn, query_vector: list[float], category: str | None, limit: int = CANDIDATES) -> list[int]:
    """Chunk ids ordered by cosine distance to the query, closest first."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT c.id FROM chunks c "
            "WHERE (%(category)s::text IS NULL OR c.category = %(category)s::text) "
            "ORDER BY c.embedding <=> %(qvec)s::vector, c.id "
            "LIMIT %(limit)s",
            {"category": category, "qvec": to_vector_literal(query_vector), "limit": limit},
        )
        return [row[0] for row in cur.fetchall()]


def keyword_search(conn, query: str, category: str | None, limit: int = CANDIDATES) -> list[int]:
    """Chunk ids ordered by PostgreSQL full text rank, best first.

    The words are joined with OR. plainto_tsquery would join them with AND,
    and a whole sentence ANDed together matches almost nothing.
    """
    terms = keyword_terms(query)
    if not terms:
        return []
    with conn.cursor() as cur:
        cur.execute(
            "SELECT c.id FROM chunks c, to_tsquery('english', %(tsquery)s) q "
            "WHERE c.tsv @@ q "
            "AND (%(category)s::text IS NULL OR c.category = %(category)s::text) "
            "ORDER BY ts_rank_cd(c.tsv, q) DESC, c.id "
            "LIMIT %(limit)s",
            {"tsquery": " | ".join(terms), "category": category, "limit": limit},
        )
        return [row[0] for row in cur.fetchall()]


def fetch_chunks(conn, chunk_ids: list[int], query_vector: list[float] | None) -> dict[int, dict]:
    """Load text, source and similarity for the chunks we decided to keep."""
    if not chunk_ids:
        return {}
    columns = "c.id, s.title, s.url, c.section, c.content, c.owasp_id"
    tables = "FROM chunks c JOIN sources s ON s.id = c.source_id WHERE c.id = ANY(%(ids)s)"
    with conn.cursor() as cur:
        if query_vector is None:
            cur.execute(f"SELECT {columns}, NULL::float8 {tables}", {"ids": list(chunk_ids)})
        else:
            cur.execute(
                f"SELECT {columns}, 1 - (c.embedding <=> %(qvec)s::vector) {tables}",
                {"ids": list(chunk_ids), "qvec": to_vector_literal(query_vector)},
            )
        rows = cur.fetchall()
    return {
        row[0]: {
            "source_title": row[1],
            "source_url": row[2],
            "section": row[3],
            "content": row[4],
            "owasp_id": row[5],
            "similarity": float(row[6]) if row[6] is not None else None,
        }
        for row in rows
    }


def count_chunks(conn) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM chunks")
        return cur.fetchone()[0]


# ---------- putting it together ----------

def retrieve(
    conn,
    embedder,
    query: str,
    category: str | None = None,
    mode: str = "hybrid",
    top_k: int = 3,
    min_similarity: float | None = None,
    candidates: int = CANDIDATES,
) -> list[RetrievedChunk]:
    """Search the knowledge base and return the best chunks, best first.

    `query` must be text we wrote ourselves (a template or an evaluation
    question). For findings, call retrieve_for_rules() instead, which
    builds the query for you.

    category=None searches everything (no routing). min_similarity=None
    switches the relevance gate off. embedder may be None for mode
    "keyword", in which case chunks have no similarity value.
    """
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}, expected one of {MODES}")
    if category is not None and category not in ALLOWED_CATEGORIES:
        raise ValueError(f"unknown category {category!r}")
    if mode != "keyword" and embedder is None:
        raise ValueError(f"mode {mode!r} needs an embedder")

    query_vector = embedder.embed([query])[0] if embedder is not None else None

    rankings = []
    if mode in ("vector", "hybrid"):
        rankings.append(vector_search(conn, query_vector, category, candidates))
    if mode in ("keyword", "hybrid"):
        rankings.append(keyword_search(conn, query, category, candidates))

    fused = rrf_fuse(rankings)
    rows = fetch_chunks(conn, [chunk_id for chunk_id, _ in fused], query_vector)

    chunks = [
        RetrievedChunk(chunk_id=chunk_id, score=score, **rows[chunk_id])
        for chunk_id, score in fused
        if chunk_id in rows
    ]
    # Gate first, then cut to top_k, so a weak chunk never pushes out a good one.
    return apply_gate(chunks, min_similarity)[:top_k]


def retrieve_for_rules(
    conn,
    embedder,
    rule_ids: list[str],
    category: str,
    top_k: int = 3,
    min_similarity: float | None = None,
) -> list[RetrievedChunk]:
    """Retrieval as the audit uses it: routed, hybrid, gated.

    The signature is the safety feature. It takes rule ids and a category,
    so there is no way to pass a tool name or description into the search.
    """
    if min_similarity is None:
        min_similarity = min_similarity_from_env()
    return retrieve(
        conn,
        embedder,
        build_query(rule_ids, category),
        category=category,
        mode="hybrid",
        top_k=top_k,
        min_similarity=min_similarity,
    )
