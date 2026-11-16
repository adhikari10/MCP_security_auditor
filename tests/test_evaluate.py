"""
Tests for the evaluation maths and the eval set file. No database needed.

The real ablation numbers can only come from running
`python -m auditor.rag.evaluate` against the ingested knowledge base.
"""

import json

import pytest

from auditor.rag.evaluate import (
    DEFAULT_EVAL_SET,
    VARIANTS,
    first_hit_rank,
    format_table,
    hit_rate,
    load_eval_set,
    matches,
    mean_reciprocal_rank,
    suggest_threshold,
    unresolved_expectations,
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
    assert len(table) == 2 + 4
    assert [label for label, _, _ in VARIANTS] == ["vector only", "keyword only", "hybrid", "hybrid + routing"]
    assert "| hybrid + routing | 0.50 (9/18) | 0.400 |" in table


def test_threshold_suggestion():
    threshold, _ = suggest_threshold(correct=[0.6, 0.5], off_topic=[0.1, 0.2])
    assert threshold == pytest.approx(0.35)
    threshold, why = suggest_threshold(correct=[0.6, 0.15], off_topic=[0.1, 0.2])
    assert threshold is None and "overlap" in why
    assert suggest_threshold([], [0.1])[0] is None


def test_shipped_eval_set_is_well_formed():
    data = load_eval_set(DEFAULT_EVAL_SET)
    assert 15 <= len(data["queries"]) <= 20
    assert len({q["id"] for q in data["queries"]}) == len(data["queries"])
    for q in data["queries"]:
        assert q["category"] in ALLOWED_CATEGORIES
        for expected in q["expected"]:
            assert expected.get("source") and expected.get("section")  # source + section, never a chunk id
            assert "chunk_id" not in expected
    assert len(data["off_topic"]) >= 3
    # The file must say it is a draft for the owner to review.
    assert "DRAFT" in " ".join(json.loads(DEFAULT_EVAL_SET.read_text(encoding="utf-8"))["note"])


def test_broken_eval_set_is_rejected(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"queries": [{"id": "x", "question": "?", "category": "general", "expected": []}]}))
    with pytest.raises(ValueError):
        load_eval_set(path)


def test_unresolved_expectations_are_reported():
    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=None):
            pass

        def fetchall(self):
            return [(*OWASP, "LLM01 Description", "LLM01")]

    class Conn:
        def cursor(self):
            return Cursor()

    queries = [
        {"id": "a", "expected": [{"source": "OWASP", "section": "Description"}]},
        {"id": "b", "expected": [{"source": "Invariant", "section": "Rug Pull"}]},
    ]
    problems = unresolved_expectations(Conn(), queries)
    assert len(problems) == 1 and problems[0].startswith("b:")
