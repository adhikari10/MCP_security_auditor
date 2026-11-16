"""
Turns text into vectors for the RAG layer.

The rest of the code only depends on the small Embedder interface, not
on sentence-transformers. That keeps the heavy model out of the tests
(they pass a fake) and makes the model easy to swap later.

The same embedder must be used for ingesting and for searching.
Vectors from two different models cannot be compared.
"""

from typing import Protocol

# Must match VECTOR(384) in db/init.sql.
EMBEDDING_DIM = 384
MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...


class SentenceTransformerEmbedder:
    """all-MiniLM-L6-v2 with normalized output.

    Normalized means every vector has length 1, so cosine distance in
    pgvector (the <=> operator) behaves the same for every chunk.
    """

    def __init__(self, model_name: str = MODEL_NAME):
        # Imported here, not at the top of the file, because loading
        # torch takes seconds and most code paths (tests, rule checks,
        # an ingest run with nothing to do) never need it.
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as e:
            raise RuntimeError(
                "sentence-transformers is not installed. Run: pip install -r requirements.txt"
            ) from e
        self.model_name = model_name
        self._model = SentenceTransformer(model_name)

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        vectors = self._model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        result = [[float(x) for x in vector] for vector in vectors]
        check_vectors(result, len(texts))
        return result


def check_vectors(vectors: list[list[float]], expected_count: int) -> None:
    """Make sure an embedder returned what the database column expects."""
    if len(vectors) != expected_count:
        raise ValueError(f"Embedder returned {len(vectors)} vectors for {expected_count} texts")
    for i, vector in enumerate(vectors):
        if len(vector) != EMBEDDING_DIM:
            raise ValueError(f"Vector {i} has {len(vector)} numbers, expected {EMBEDDING_DIM}")


def to_pgvector(vector: list[float]) -> str:
    """pgvector's text format, for example '[0.1,0.2]'.

    Ingest and search both use this one function, so the stored vectors
    and the query vector are always written the same way. Always passed
    as a query parameter and cast with ::vector, never pasted into SQL.
    """
    return "[" + ",".join(repr(float(x)) for x in vector) + "]"


_default: Embedder | None = None


def get_embedder() -> Embedder:
    """The shared real embedder. The model is loaded once, on first use."""
    global _default
    if _default is None:
        _default = SentenceTransformerEmbedder()
    return _default
