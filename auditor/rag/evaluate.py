"""
Retrieval evaluation: does the search find the right part of the
knowledge base?

Needs the database running, the knowledge base ingested and the real
embedding model. From the project root:

    python -m auditor.rag.evaluate
    python -m auditor.rag.evaluate --eval-set path/to/other_set.json

What it reports:
- Hit rate in top 3: for how many questions is a correct chunk in the
  first three results.
- MRR (mean reciprocal rank): 1/rank of the first correct chunk, averaged.
  It rewards putting the right chunk first, not just somewhere in the top 3.
- An ablation over four variants, so we can see what each part adds:
  vector only, keyword only, hybrid, hybrid + routing.
- Similarity numbers to choose the relevance gate threshold from.

Read the result honestly. If "vector only" matches or beats "hybrid" on
this knowledge base, that is a real finding and the simpler variant is
the right choice.

A correct answer is identified by source + section (and OWASP id), never
by chunk id. Chunk ids change every time the knowledge base is ingested
again, source and section do not.
"""

import argparse
import json
import sys
from pathlib import Path

from auditor.rag.retrieve import ROUTING, RetrievedChunk, build_query, count_chunks, retrieve

DEFAULT_EVAL_SET = Path(__file__).resolve().parent / "eval_set.json"

TOP_K = 3
DEPTH = 10  # how far down the ranking we look when computing MRR

# (label, search mode, use category routing)
VARIANTS = [
    ("vector only", "vector", False),
    ("keyword only", "keyword", False),
    ("hybrid", "hybrid", False),
    ("hybrid + routing", "hybrid", True),
]


# ---------- pure functions, tested without a database ----------

def load_eval_set(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    queries = data.get("queries", [])
    for q in queries:
        for key in ("id", "question", "category", "expected"):
            if key not in q:
                raise ValueError(f"eval query {q.get('id', '?')} is missing '{key}'")
        if not q["expected"]:
            raise ValueError(f"eval query {q['id']} has no expected answer")
    return {"queries": queries, "off_topic": data.get("off_topic", [])}


def matches(expected: dict, source_title: str, source_url: str, section: str, owasp_id: str | None) -> bool:
    """True when a chunk satisfies every field the expected answer gives."""
    if not any(expected.get(key) for key in ("source", "section", "owasp_id")):
        return False  # an empty expectation would match everything
    if expected.get("source"):
        wanted = expected["source"].lower()
        if wanted not in source_title.lower() and wanted not in source_url.lower():
            return False
    if expected.get("section") and expected["section"].lower() not in section.lower():
        return False
    if expected.get("owasp_id") and expected["owasp_id"].lower() != (owasp_id or "").lower():
        return False
    return True


def chunk_is_correct(chunk: RetrievedChunk, expected_list: list[dict]) -> bool:
    return any(
        matches(e, chunk.source_title, chunk.source_url, chunk.section, chunk.owasp_id) for e in expected_list
    )


def first_hit_rank(chunks: list[RetrievedChunk], expected_list: list[dict]) -> int | None:
    """Position (starting at 1) of the first correct chunk, or None."""
    for rank, chunk in enumerate(chunks, start=1):
        if chunk_is_correct(chunk, expected_list):
            return rank
    return None


def hit_rate(ranks: list[int | None], k: int = TOP_K) -> float:
    if not ranks:
        return 0.0
    return sum(1 for r in ranks if r is not None and r <= k) / len(ranks)


def mean_reciprocal_rank(ranks: list[int | None]) -> float:
    if not ranks:
        return 0.0
    return sum(1.0 / r for r in ranks if r is not None) / len(ranks)


def format_table(rows: list[tuple[str, float, float]], n_queries: int) -> str:
    """Markdown table, so it can be pasted into the README as it is."""
    lines = [
        f"| Variant | Hit rate @{TOP_K} | MRR |",
        "|---|---|---|",
    ]
    for label, hit, mrr in rows:
        lines.append(f"| {label} | {hit:.2f} ({round(hit * n_queries)}/{n_queries}) | {mrr:.3f} |")
    return "\n".join(lines)


def suggest_threshold(correct: list[float], off_topic: list[float]) -> tuple[float | None, str]:
    """Pick a gate threshold between off-topic and correct similarities.

    Returns (threshold or None, explanation). None means the two groups
    overlap, so no single number separates them cleanly.
    """
    if not correct or not off_topic:
        return None, "not enough data to suggest a threshold"
    lowest_correct, highest_off = min(correct), max(off_topic)
    if lowest_correct <= highest_off:
        return None, (
            f"correct answers go as low as {lowest_correct:.3f} and off-topic results as high as "
            f"{highest_off:.3f}. They overlap, so any threshold either drops good chunks or lets "
            "bad ones through. Look at the per-question numbers before choosing."
        )
    middle = (lowest_correct + highest_off) / 2
    return middle, (
        f"lowest correct answer {lowest_correct:.3f}, highest off-topic result {highest_off:.3f}. "
        f"The midpoint {middle:.3f} separates them on this set."
    )


# ---------- needs the database ----------

def unresolved_expectations(conn, queries: list[dict]) -> list[str]:
    """Expected answers that match no chunk at all.

    These are mistakes in the eval set (or a section that was never
    ingested), not retrieval misses. Fix them before trusting the numbers.
    """
    with conn.cursor() as cur:
        cur.execute(
            "SELECT s.title, s.url, c.section, c.owasp_id "
            "FROM chunks c JOIN sources s ON s.id = c.source_id"
        )
        rows = cur.fetchall()
    problems = []
    for q in queries:
        for expected in q["expected"]:
            if not any(matches(expected, *row) for row in rows):
                problems.append(f"{q['id']}: no chunk matches {json.dumps(expected)}")
    return problems


def run_variant(conn, embedder, queries: list[dict], mode: str, routed: bool) -> list[int | None]:
    ranks = []
    for q in queries:
        chunks = retrieve(
            conn,
            embedder,
            q["question"],
            category=q["category"] if routed else None,
            mode=mode,
            top_k=DEPTH,
            min_similarity=None,  # the gate is off here, we are measuring ranking
        )
        ranks.append(first_hit_rank(chunks, q["expected"]))
    return ranks


def gate_data(conn, embedder, eval_set: dict) -> tuple[list[float], list[float]]:
    """Similarities of correct chunks, and of the best result for off-topic questions."""
    correct = []
    for q in eval_set["queries"]:
        chunks = retrieve(conn, embedder, q["question"], category=q["category"], top_k=DEPTH)
        for chunk in chunks:
            if chunk_is_correct(chunk, q["expected"]) and chunk.similarity is not None:
                correct.append(chunk.similarity)
                break
    off_topic = []
    for question in eval_set["off_topic"]:
        chunks = retrieve(conn, embedder, question, mode="vector", top_k=1)
        if chunks and chunks[0].similarity is not None:
            off_topic.append(chunks[0].similarity)
    return correct, off_topic


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate retrieval on the knowledge base.")
    parser.add_argument("--eval-set", type=Path, default=DEFAULT_EVAL_SET)
    args = parser.parse_args(argv)

    eval_set = load_eval_set(args.eval_set)
    queries = eval_set["queries"]

    try:
        from auditor.rag.db import connect
        conn = connect()
    except Exception as e:
        print(f"Could not connect to the database: {e}")
        print("Is the container running? Try: docker compose up -d")
        return 1
    try:
        from auditor.rag.embedder import get_embedder
        embedder = get_embedder()
    except Exception as e:
        print(f"Could not load the embedding model: {type(e).__name__}: {e}")
        conn.close()
        return 1

    with conn:
        total = count_chunks(conn)
        if total == 0:
            print("The knowledge base is empty. Ingest it first, then run this again.")
            return 1
        print(f"Knowledge base: {total} chunks. Eval set: {len(queries)} questions ({args.eval_set.name}).")
        print("Note: the eval set is a draft until the project owner has reviewed it.\n")

        problems = unresolved_expectations(conn, queries)
        if problems:
            print("WARNING: these expected answers match nothing in the knowledge base.")
            print("They will always count as misses. Fix the eval set before trusting the numbers.")
            for p in problems:
                print(f"  - {p}")
            print()

        rows, all_ranks = [], {}
        for label, mode, routed in VARIANTS:
            ranks = run_variant(conn, embedder, queries, mode, routed)
            all_ranks[label] = ranks
            rows.append((label, hit_rate(ranks), mean_reciprocal_rank(ranks)))

        print(format_table(rows, len(queries)))

        print(f"\nRank of the first correct chunk per question ('-' = not in the top {DEPTH}):")
        print("  id    " + "  ".join(f"{label:>16}" for label, _, _ in VARIANTS))
        for i, q in enumerate(queries):
            cells = "  ".join(f"{(all_ranks[label][i] or '-'):>16}" for label, _, _ in VARIANTS)
            print(f"  {q['id']:<5} {cells}")

        print("\nRelevance gate (cosine similarity):")
        correct, off_topic = gate_data(conn, embedder, eval_set)
        if correct:
            print(f"  correct answers:   min {min(correct):.3f}, max {max(correct):.3f}, n={len(correct)}")
        if off_topic:
            print(f"  off-topic results: min {min(off_topic):.3f}, max {max(off_topic):.3f}, n={len(off_topic)}")
        threshold, why = suggest_threshold(correct, off_topic)
        print(f"  {why}")
        if threshold is not None:
            print(f"  Suggested: RAG_MIN_SIMILARITY={threshold:.2f}")

        # The audit does not search with questions, it searches with the
        # rule templates. The gate must not throw those results away.
        print("\n  Similarity of the top 3 chunks for each rule template (what the audit really runs):")
        for rule_id, category in ROUTING.items():
            chunks = retrieve(conn, embedder, build_query([rule_id], category), category=category, top_k=3)
            sims = ", ".join(f"{c.similarity:.3f}" for c in chunks if c.similarity is not None) or "no results"
            print(f"    {rule_id} ({category}): {sims}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
