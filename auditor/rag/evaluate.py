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
- An ablation over five variants, so we can separate search mode from routing:
  vector only, keyword only, hybrid, vector + routing, hybrid + routing.
- Similarity numbers to choose the relevance gate threshold from.

Read the result honestly. If "vector only" matches or beats "hybrid" on
this knowledge base, that is a real finding and the simpler variant is
the right choice.

A correct answer is identified by source plus section or a phrase from
the text (`contains`), never by chunk id. Chunk ids change every time the
knowledge base is ingested again. A phrase from the text also survives a
change of chunk sizes, which a section name of a merged chunk may not.
"""

import argparse
import json
import random
import sys
from pathlib import Path

from auditor.rag.retrieve import ROUTING, RetrievedChunk, build_query, count_chunks, retrieve

DEFAULT_EVAL_SET = Path(__file__).resolve().parent / "eval_set.json"
DEFAULT_SPLIT_SEED = 20261202
SPLITS = ("dev", "test")

TOP_K = 3
DEPTH = 10  # how far down the ranking we look when computing MRR

# (label, search mode, use category routing)
VARIANTS = [
    ("vector only", "vector", False),
    ("keyword only", "keyword", False),
    ("hybrid", "hybrid", False),
    ("vector + routing", "vector", True),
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
    seed = data.get("split_seed", DEFAULT_SPLIT_SEED)
    split_by_id = assign_splits(queries, seed)
    for q in queries:
        q.setdefault("split", split_by_id[q["id"]])
        if q["split"] not in SPLITS:
            raise ValueError(f"eval query {q['id']} has invalid split '{q['split']}'")
    return {
        "queries": queries,
        "off_topic": data.get("off_topic", []),
        "known_gaps": data.get("known_gaps", []),
        "split_seed": seed,
    }


def assign_splits(queries: list[dict], seed: int = DEFAULT_SPLIT_SEED) -> dict[str, str]:
    """Assign a stable, approximately 80/20 dev/test split within each category."""
    rng = random.Random(seed)
    by_category: dict[str, list[str]] = {}
    for query in queries:
        by_category.setdefault(query["category"], []).append(query["id"])

    assignments = {}
    for ids in by_category.values():
        ids = sorted(ids)
        rng.shuffle(ids)
        n_test = max(1, round(len(ids) * 0.2)) if len(ids) > 1 else 1
        for query_id in ids[:n_test]:
            assignments[query_id] = "test"
        for query_id in ids[n_test:]:
            assignments[query_id] = "dev"
    return assignments


def _plain(text: str) -> str:
    """Lowercase with single spaces, so a line break in the document doesn't break a match."""
    return " ".join(text.split()).lower()


def matches(expected: dict, source_title: str, source_url: str, section: str,
            owasp_id: str | None, content: str = "") -> bool:
    """True when a chunk satisfies every field the expected answer gives."""
    if not any(expected.get(key) for key in ("source", "section", "owasp_id", "contains")):
        return False  # an empty expectation would match everything
    if expected.get("contains") and _plain(expected["contains"]) not in _plain(content):
        return False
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
        matches(e, chunk.source_title, chunk.source_url, chunk.section, chunk.owasp_id, chunk.content)
        for e in expected_list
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


def suggest_threshold(
    correct: list[float],
    off_topic: list[float],
    template_top1: dict[str, float | None] | None = None,
) -> tuple[float | None, str]:
    """Pick a gate threshold, or explain why no safe one exists.

    The gate has to sit above what off-topic questions reach and below
    two things: the correct answers of the eval questions, and the best
    chunk of every rule template. The templates matter most, because they
    are what the audit really searches with. They are long and worded
    differently from the questions, so they score differently. A threshold
    above a template's best chunk would silently remove every explanation
    for that rule, so we never suggest one.

    Returns (threshold or None, explanation).
    """
    if not correct or not off_topic:
        return None, "not enough data to suggest a threshold"
    highest_off = max(off_topic)

    limits = [("the lowest correct answer", min(correct))]
    for rule_id, similarity in (template_top1 or {}).items():
        if similarity is None:
            return None, (
                f"the template for {rule_id} found nothing at all. Fix the knowledge base or the "
                "template first, a threshold cannot help here."
            )
        limits.append((f"the best chunk for the {rule_id} template", similarity))
    name, ceiling = min(limits, key=lambda item: item[1])

    if ceiling <= highest_off:
        return None, (
            f"{name} scores {ceiling:.3f}, and off-topic results reach {highest_off:.3f}. They overlap, "
            "so any threshold either drops good chunks or lets bad ones through. No value suggested. "
            "Look at the per-question and per-template numbers before choosing."
        )
    middle = (ceiling + highest_off) / 2
    return middle, (
        f"highest off-topic result {highest_off:.3f}, and the lowest thing that must pass is {name} "
        f"at {ceiling:.3f}. The midpoint {middle:.3f} separates them on this set."
    )


LOOSE_LIMIT = 3  # more correct chunks than this and a question stops measuring much


# ---------- needs the database ----------

def check_expectations(rows: list[tuple], queries: list[dict]) -> tuple[list[str], list[str]]:
    """Look for mistakes in the eval set itself. Pure function.

    `rows` are (source title, url, section, owasp_id, content, category)
    for every chunk. Returns (unresolved, loose):
    - unresolved: an expected answer that matches no chunk at all. It would
      always count as a miss, which is a bug in the eval set, not in retrieval.
    - loose: a question where many chunks count as correct. If a large share
      of a category is "correct", even a random top 3 would hit, the numbers
      look good and prove nothing, and routing gets credit it didn't earn.
    """
    unresolved, loose = [], []
    for q in queries:
        correct = set()
        for expected in q["expected"]:
            found = {i for i, row in enumerate(rows) if matches(expected, *row[:5])}
            if not found:
                unresolved.append(f"{q['id']}: no chunk matches {json.dumps(expected)}")
            correct |= found
        if len(correct) > LOOSE_LIMIT:
            in_category = sum(1 for row in rows if row[5] == q.get("category"))
            loose.append(
                f"{q['id']}: {len(correct)} chunks count as correct "
                f"(its category '{q.get('category')}' has {in_category} chunks)"
            )
    return unresolved, loose


def load_chunk_rows(conn) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT s.title, s.url, c.section, c.owasp_id, c.content, c.category "
            "FROM chunks c JOIN sources s ON s.id = c.source_id"
        )
        return cur.fetchall()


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

        unresolved, loose = check_expectations(load_chunk_rows(conn), queries)
        if unresolved:
            print("WARNING: these expected answers match nothing in the knowledge base.")
            print("They will always count as misses. Fix the eval set before trusting the numbers.")
            print("(Questions about the Invariant Labs post need that source ingested, it is fetched at ingest.)")
            for p in unresolved:
                print(f"  - {p}")
            print()
        if loose:
            print(f"WARNING: these questions accept more than {LOOSE_LIMIT} chunks as correct.")
            print("They are easy to hit by chance. Point them at a more specific phrase.")
            for p in loose:
                print(f"  - {p}")
            print()

        rows, all_ranks = [], {}
        for label, mode, routed in VARIANTS:
            ranks = run_variant(conn, embedder, queries, mode, routed)
            all_ranks[label] = ranks
            rows.append((label, hit_rate(ranks), mean_reciprocal_rank(ranks)))

        print("All questions (reference)")
        print(format_table(rows, len(queries)))
        for split in SPLITS:
            split_queries = [q for q in queries if q["split"] == split]
            if not split_queries:
                print(f"\nWARNING: {split} split is empty.")
                continue
            split_rows = []
            print(f"\n{split.title()} split ({len(split_queries)} questions, seed {eval_set['split_seed']})")
            for label, mode, routed in VARIANTS:
                ranks = run_variant(conn, embedder, split_queries, mode, routed)
                split_rows.append((label, hit_rate(ranks), mean_reciprocal_rank(ranks)))
            print(format_table(split_rows, len(split_queries)))
        print("\nRead with care: routing removes every chunk of the other categories before searching.")
        print("A large part of the knowledge base is tagged 'general' and only competes in the three")
        print("unrouted variants, so part of any gain from routing comes from how the knowledge base")
        print("is tagged, not from better search.")

        print(f"\nRank of the first correct chunk per question ('-' = not in the top {DEPTH}):")
        print("  id    " + "  ".join(f"{label:>16}" for label, _, _ in VARIANTS))
        for i, q in enumerate(queries):
            cells = "  ".join(f"{(all_ranks[label][i] or '-'):>16}" for label, _, _ in VARIANTS)
            print(f"  {q['id']:<5} {cells}")

        if eval_set["known_gaps"]:
            print("\nKnown gaps (not scored, the knowledge base has no real answer yet):")
            for gap in eval_set["known_gaps"]:
                print(f"  - {gap.get('question')}  ({gap.get('why')})")

        print("\nRelevance gate (cosine similarity):")
        correct, off_topic = gate_data(conn, embedder, eval_set)
        if correct:
            print(f"  correct answers:   min {min(correct):.3f}, max {max(correct):.3f}, n={len(correct)}")
        if off_topic:
            print(f"  off-topic results: min {min(off_topic):.3f}, max {max(off_topic):.3f}, n={len(off_topic)}")

        # The audit does not search with questions, it searches with the
        # rule templates. The gate must not throw those results away, so
        # the suggestion below is capped by them.
        print("  top 3 chunks for each rule template (what the audit really runs):")
        template_top1: dict[str, float | None] = {}
        for rule_id, category in ROUTING.items():
            chunks = retrieve(conn, embedder, build_query([rule_id], category), category=category, top_k=3)
            sims = [c.similarity for c in chunks if c.similarity is not None]
            template_top1[rule_id] = max(sims) if sims else None
            print(f"    {rule_id} ({category}): {', '.join(f'{x:.3f}' for x in sims) or 'no results'}")

        threshold, why = suggest_threshold(correct, off_topic, template_top1)
        print(f"  {why}")
        if threshold is not None:
            print(f"  Suggested: RAG_MIN_SIMILARITY={threshold:.2f}")
            print("  With this value, the best chunk of every rule template still passes the gate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
