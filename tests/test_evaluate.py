"""
Tests for the evaluation maths and the eval set file. No database needed.

The real ablation numbers can only come from running
`python -m auditor.rag.evaluate` against the ingested knowledge base.
"""

import json

import pytest

from auditor.rag.evaluate import (
    DEFAULT_EVAL_SET,
    LOOSE_LIMIT,
    check_expectations,
    VARIANTS,
    assign_splits,
    first_hit_rank,
    format_table,
    hit_rate,
    load_eval_set,
    matches,
    mean_reciprocal_rank,
    run_variant,
    suggest_threshold,
)
from auditor.rag.retrieve import ALLOWED_CATEGORIES
from tests.rag_fakes import chunk

OWASP = ("OWASP Top 10 for LLM Applications 2025", "https://genai.owasp.org/llm-top-10/")


def test_match_needs_every_given_field():
    expected = {"source": "owasp", "owasp_id": "LLM06", "section": "prevention"}
    assert matches(expected, *OWASP, "LLM06 Prevention and Mitigation Strategies", "LLM06")
    assert not matches(expected, *OWASP, "LLM06 Prevention and Mitigation Strategies", "LLM01")
    assert not matches(expected, *OWASP, "LLM06 Description", "LLM06")
    assert not matches(expected, "Some blog", "https://example.test", "Prevention", "LLM06")


def test_match_source_can_be_in_title_or_url():
    assert matches({"source": "genai.owasp.org"}, *OWASP, "Anything", None)
    assert not matches({"owasp_id": "LLM01"}, *OWASP, "Anything", None)


def test_match_on_a_phrase_from_the_text():
    content = "Utilise human-in-the-loop control to require a human to\napprove   high-impact actions."
    expected = {"source": "OWASP", "contains": "Require a human to approve high-impact actions"}
    # Case and line breaks in the document don't matter.
    assert matches(expected, *OWASP, "Any section (and 1 more)", "LLM06", content)
    assert not matches(expected, *OWASP, "Any section", "LLM06", "Some other text.")
    assert not matches(expected, "Blog", "https://example.test", "Any section", "LLM06", content)
    assert first_hit_rank([chunk(1), chunk(2)], [{"contains": "text number 2"}]) == 2


def test_empty_expectation_matches_nothing():
    assert not matches({}, *OWASP, "Anything", "LLM01")


def test_first_hit_rank():
    chunks = [
        chunk(1, section="LLM01 Description"),
        chunk(2, section="LLM01 Prevention and Mitigation Strategies"),
    ]
    assert first_hit_rank(chunks, [{"source": "OWASP", "section": "Prevention"}]) == 2
    assert first_hit_rank(chunks, [{"source": "Invariant"}, {"section": "Description"}]) == 1
    assert first_hit_rank(chunks, [{"source": "Invariant"}]) is None
    assert first_hit_rank([], [{"source": "OWASP"}]) is None


def test_hit_rate_in_top_3():
    ranks = [1, 3, 4, None]
    assert hit_rate(ranks, k=3) == 0.5
    assert hit_rate(ranks, k=1) == 0.25
    assert hit_rate([]) == 0.0


def test_mrr():
    assert mean_reciprocal_rank([1, 2, None, 4]) == pytest.approx((1 + 0.5 + 0 + 0.25) / 4)
    assert mean_reciprocal_rank([]) == 0.0


def test_table_has_one_row_per_variant():
    rows = [(label, 0.5, 0.4) for label, _, _ in VARIANTS]
    table = format_table(rows, 18).splitlines()
    assert len(table) == 2 + len(VARIANTS)
    assert [label for label, _, _ in VARIANTS] == [
        "vector only", "keyword only", "hybrid", "vector + routing", "hybrid + routing"
    ]
    assert "| hybrid + routing | 0.50 (9/18) | 0.400 |" in table


def test_vector_plus_routing_uses_vector_search_with_category_filter(monkeypatch):
    import auditor.rag.evaluate as evaluate

    variant = next(v for v in VARIANTS if v[0] == "vector + routing")
    calls = []

    def fake_retrieve(*args, **kwargs):
        calls.append(kwargs)
        return []

    monkeypatch.setattr(evaluate, "retrieve", fake_retrieve)
    ranks = run_variant(
        conn=object(),
        embedder=object(),
        queries=[{"question": "q", "category": "tool_poisoning", "expected": []}],
        mode=variant[1],
        routed=variant[2],
    )

    assert ranks == [None]
    assert calls[0]["mode"] == "vector"
    assert calls[0]["category"] == "tool_poisoning"


def test_threshold_suggestion():
    threshold, _ = suggest_threshold(correct=[0.6, 0.5], off_topic=[0.1, 0.2])
    assert threshold == pytest.approx(0.35)
    threshold, why = suggest_threshold(correct=[0.6, 0.15], off_topic=[0.1, 0.2])
    assert threshold is None and "overlap" in why
    assert suggest_threshold([], [0.1])[0] is None


def test_threshold_is_capped_by_the_rule_templates():
    # Questions score 0.6 and up, but the R004 template only reaches 0.30.
    # The question midpoint (0.40) would gate out every R004 explanation.
    templates = {"MCP-R001": 0.55, "MCP-R004": 0.30}
    threshold, why = suggest_threshold(correct=[0.6, 0.7], off_topic=[0.2], template_top1=templates)
    assert threshold == pytest.approx(0.25)
    assert threshold < min(templates.values())
    assert "MCP-R004" in why


def test_no_threshold_when_a_template_is_not_above_off_topic():
    threshold, why = suggest_threshold([0.6], [0.2], template_top1={"MCP-R004": 0.18})
    assert threshold is None and "MCP-R004" in why and "overlap" in why
    threshold, why = suggest_threshold([0.6], [0.2], template_top1={"MCP-R004": None})
    assert threshold is None and "found nothing" in why


def test_shipped_eval_set_is_well_formed():
    data = load_eval_set(DEFAULT_EVAL_SET)
    assert 45 <= len(data["queries"]) <= 55
    assert len({q["id"] for q in data["queries"]}) == len(data["queries"])
    for q in data["queries"]:
        assert q["category"] in ALLOWED_CATEGORIES
        assert q["split"] in {"dev", "test"}
        for expected in q["expected"]:
            # Identified by source plus a phrase or a section, never by chunk id.
            assert expected.get("source")
            assert expected.get("contains") or expected.get("section")
            assert "chunk_id" not in expected
    assert len(data["off_topic"]) >= 3
    assert "known_gaps" in data
    raw = json.loads(DEFAULT_EVAL_SET.read_text(encoding="utf-8"))
    assert {q["id"]: q["split"] for q in data["queries"]} == assign_splits(
        raw["queries"], seed=raw["split_seed"]
    )
    # Every rule the audit can raise needs at least one scored question in its category.
    scored = {q["category"] for q in data["queries"]}
    assert {"excessive_agency", "tool_poisoning", "secrets_exposure"} <= scored
    # The file must say it is a draft for the owner to review.
    assert "DRAFT" in " ".join(raw["note"])


def test_split_assignment_is_fixed_and_category_stratified():
    queries = [
        {"id": f"q{i:02}", "category": "tool_poisoning" if i < 10 else "secrets_exposure"}
        for i in range(20)
    ]
    first = assign_splits(queries, seed=41)
    assert first == assign_splits(queries, seed=41)
    assert first != assign_splits(queries, seed=42)
    assert {first[q["id"]] for q in queries[:10]} == {"dev", "test"}
    assert {first[q["id"]] for q in queries[10:]} == {"dev", "test"}


def test_broken_eval_set_is_rejected(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"queries": [{"id": "x", "question": "?", "category": "general", "expected": []}]}))
    with pytest.raises(ValueError):
        load_eval_set(path)


def _row(section, content, category="tool_poisoning", owasp_id="LLM01"):
    return (*OWASP, section, owasp_id, content, category)


def test_unresolved_expectations_are_reported():
    rows = [_row("LLM01 Description", "Prompt injection alters behavior.")]
    queries = [
        {"id": "a", "category": "tool_poisoning", "expected": [{"source": "OWASP", "contains": "alters behavior"}]},
        {"id": "b", "category": "tool_poisoning", "expected": [{"source": "Invariant", "contains": "rug pull"}]},
    ]
    unresolved, loose = check_expectations(rows, queries)
    assert len(unresolved) == 1 and unresolved[0].startswith("b:")
    assert loose == []


def test_loose_expectations_are_reported():
    # "section contains Prevention" matches most of the category, so a
    # random top 3 would nearly always hit. That must be flagged.
    rows = [_row(f"LLM01 Prevention > {i}. Step", f"advice number {i}") for i in range(LOOSE_LIMIT + 2)]
    rows.append(_row("LLM01 Description", "something else"))
    queries = [
        {"id": "wide", "category": "tool_poisoning", "expected": [{"source": "OWASP", "section": "Prevention"}]},
        {"id": "exact", "category": "tool_poisoning", "expected": [{"source": "OWASP", "contains": "advice number 2"}]},
    ]
    unresolved, loose = check_expectations(rows, queries)
    assert unresolved == []
    assert len(loose) == 1 and loose[0].startswith("wide: 5 chunks")
    assert "has 6 chunks" in loose[0]


def test_script_runs_end_to_end_with_fakes(monkeypatch, capsys, tmp_path):
    """Smoke test of main(). The numbers mean nothing here, the point is
    that the whole script runs and prints every part."""
    import sys
    import types

    from auditor.rag import evaluate
    from tests.rag_fakes import FakeConn, FakeEmbedder

    conn = FakeConn(vector_ids=[1, 2, 3], keyword_ids=[2], similarities={1: 0.7, 2: 0.6, 3: 0.5})
    monkeypatch.setitem(sys.modules, "auditor.rag.db", types.SimpleNamespace(connect=lambda: conn))
    monkeypatch.setitem(sys.modules, "auditor.rag.embedder", types.SimpleNamespace(get_embedder=FakeEmbedder))

    eval_set = tmp_path / "set.json"
    eval_set.write_text(json.dumps({
        "queries": [
            {"id": "t1", "question": "first?", "category": "general",
             "expected": [{"source": "Doc 2", "contains": "content 2"}]},
            {"id": "t2", "question": "second?", "category": "general",
             "expected": [{"source": "Doc 99", "contains": "nowhere"}]},
        ],
        "off_topic": ["bread?"],
        "known_gaps": [{"question": "gap?", "why": "not covered"}],
    }))

    assert evaluate.main(["--eval-set", str(eval_set)]) == 0
    out = capsys.readouterr().out
    assert "t2: no chunk matches" in out
    for label, _, _ in VARIANTS:
        assert f"| {label} |" in out
    assert "| hybrid | 0.50 (1/2) | 0.500 |" in out  # chunk 2 is in both lists, so it ranks first
    assert "Dev split (1 questions" in out
    assert "Test split (1 questions" in out
    assert "Known gaps" in out and "gap?" in out
    assert "MCP-R004 (secrets_exposure): 0.600, 0.700, 0.500" in out  # printed in ranked order
    # Off-topic reaches 0.7 in this fake, the same as the templates, so no value may be suggested.
    assert "No value suggested" in out
    assert "Suggested: RAG_MIN_SIMILARITY" not in out
    assert conn.closed
