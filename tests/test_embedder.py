"""
Tests for the embedder interface, using a fake. The real model is not
loaded here: it needs a large download, and these tests must run offline.
"""

import builtins
import hashlib
import math

import pytest

from auditor.rag import embedder as embedder_module
from auditor.rag.embedder import EMBEDDING_DIM, Embedder, SentenceTransformerEmbedder, check_vectors, get_embedder


class FakeEmbedder:
    """Deterministic stand-in: same text always gives the same unit vector."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        vectors = []
        for text in texts:
            digest = hashlib.sha256(text.encode("utf-8")).digest()
            raw = [digest[i % len(digest)] / 255.0 + 0.01 for i in range(EMBEDDING_DIM)]
            norm = math.sqrt(sum(x * x for x in raw))
            vectors.append([x / norm for x in raw])
        return vectors


def use(embedder: Embedder, texts: list[str]) -> list[list[float]]:
    """Stands in for any code that only knows the Embedder interface."""
    return embedder.embed(texts)


def test_dimension_matches_the_database_column():
    from auditor.rag.db import EMBEDDING_TYPE
    assert EMBEDDING_TYPE == f"vector({EMBEDDING_DIM})"
    assert EMBEDDING_DIM == 384


def test_fake_embedder_satisfies_the_interface():
    vectors = use(FakeEmbedder(), ["one", "two", "one"])
    check_vectors(vectors, 3)
    assert vectors[0] == vectors[2]
    assert vectors[0] != vectors[1]
    assert math.isclose(sum(x * x for x in vectors[0]), 1.0, rel_tol=1e-9)
    assert all(isinstance(x, float) for x in vectors[0])


def test_real_embedder_has_the_same_method():
    assert callable(getattr(SentenceTransformerEmbedder, "embed"))


def test_check_vectors_catches_wrong_count_and_wrong_size():
    good = [[0.0] * EMBEDDING_DIM]
    check_vectors(good, 1)
    with pytest.raises(ValueError, match="1 vectors for 2 texts"):
        check_vectors(good, 2)
    with pytest.raises(ValueError, match="expected 384"):
        check_vectors([[0.0] * 383], 1)


def test_importing_the_module_does_not_load_sentence_transformers():
    # Checked in a fresh interpreter, so other tests cannot affect it.
    import subprocess
    import sys
    from pathlib import Path

    code = (
        "import sys, auditor.rag.embedder, auditor.rag.chunker\n"
        "assert 'sentence_transformers' not in sys.modules\n"
        "assert 'torch' not in sys.modules\n"
    )
    root = Path(__file__).resolve().parent.parent
    result = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_missing_package_gives_a_clear_error(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "sentence_transformers":
            raise ImportError("no module")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="pip install -r requirements.txt"):
        SentenceTransformerEmbedder()


def test_real_embedder_normalizes_and_returns_plain_floats(monkeypatch):
    """Swap in a fake sentence_transformers package to check how it is called."""
    import sys
    import types

    seen = {}

    class FakeModel:
        def __init__(self, name):
            seen["name"] = name

        def encode(self, texts, **kwargs):
            seen["kwargs"] = kwargs
            return [[1] * EMBEDDING_DIM for _ in texts]

    fake_package = types.ModuleType("sentence_transformers")
    fake_package.SentenceTransformer = FakeModel
    monkeypatch.setitem(sys.modules, "sentence_transformers", fake_package)

    e = SentenceTransformerEmbedder()
    vectors = e.embed(["a", "b"])
    assert seen["name"] == "sentence-transformers/all-MiniLM-L6-v2"
    assert seen["kwargs"]["normalize_embeddings"] is True
    assert len(vectors) == 2 and len(vectors[0]) == EMBEDDING_DIM
    assert type(vectors[0][0]) is float
    assert e.embed([]) == []


def test_get_embedder_builds_once_and_reuses(monkeypatch):
    built = []

    class Stub:
        def __init__(self):
            built.append(self)

        def embed(self, texts):
            return []

    monkeypatch.setattr(embedder_module, "SentenceTransformerEmbedder", Stub)
    monkeypatch.setattr(embedder_module, "_default", None)
    assert get_embedder() is get_embedder()
    assert len(built) == 1
