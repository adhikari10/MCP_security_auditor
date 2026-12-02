"""
Fakes shared by the RAG tests, so they need no database, no embedding
model and no API.
"""

from types import SimpleNamespace

from auditor.rag.retrieve import RetrievedChunk


class FakeEmbedder:
    """Same shape as the real embedder: texts in, 384-number vectors out."""

    def __init__(self):
        self.texts = []

    def embed(self, texts):
        self.texts.extend(texts)
        return [[1.0] + [0.0] * 383 for _ in texts]


class FakeLLM:
    """Pretends to be AsyncOpenAI. Returns one canned reply, or raises."""

    def __init__(self, reply="", error=None):
        self.reply = reply
        self.error = error
        self.calls = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    async def _create(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        message = SimpleNamespace(content=self.reply)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])

    def sent_text(self):
        """Everything that was sent to the 'API', as one string."""
        return "\n".join(m["content"] for call in self.calls for m in call["messages"])


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.conn.executed.append((sql, params))
        if "count(*)" in sql:
            self.rows = [(len(self.conn.chunks),)]
        elif "to_tsquery" in sql:
            self.rows = [(i,) for i in self.conn.keyword_ids]
        elif "JOIN sources" in sql and params is None:
            # evaluate.load_chunk_rows: title, url, section, owasp_id, content, category
            self.rows = [(c[1], c[2], c[3], c[5], c[4], "general") for c in self.conn.chunks.values()]
        elif "JOIN sources" in sql:
            self.rows = [self.conn.chunks[i] for i in params["ids"] if i in self.conn.chunks]
        elif "ORDER BY c.embedding" in sql:
            self.rows = [(i,) for i in self.conn.vector_ids]
        else:
            raise AssertionError(f"unexpected SQL: {sql}")

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.rows[0] if self.rows else None


class FakeConn:
    """Answers the few queries retrieve.py sends, and records them."""

    def __init__(self, vector_ids=(), keyword_ids=(), similarities=None):
        self.vector_ids = list(vector_ids)
        self.keyword_ids = list(keyword_ids)
        similarities = similarities or {}
        self.chunks = {
            i: (i, f"Doc {i}", f"https://example.test/{i}", f"Section {i}", f"content {i}", None,
                similarities.get(i, 0.9))
            for i in set(self.vector_ids) | set(self.keyword_ids)
        }
        self.executed = []
        self.closed = False
        self.rolled_back = 0

    def cursor(self):
        return FakeCursor(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def rollback(self):
        self.rolled_back += 1

    def close(self):
        self.closed = True


def chunk(chunk_id=1, similarity=0.8, title="OWASP Top 10 for LLM Applications 2025",
          section="LLM01 Prevention and Mitigation Strategies", owasp_id="LLM01"):
    return RetrievedChunk(
        chunk_id=chunk_id,
        source_title=title,
        source_url=f"https://example.test/doc#{chunk_id}",
        section=section,
        content=f"Guidance text number {chunk_id}.",
        score=1 / (60 + chunk_id),
        similarity=similarity,
        owasp_id=owasp_id,
    )
