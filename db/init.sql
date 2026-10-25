-- Schema for the RAG knowledge base.

CREATE EXTENSION IF NOT EXISTS vector;

-- One row per source document. The knowledge base is a trust boundary:
-- recording version and hash makes any change to a document visible.
CREATE TABLE IF NOT EXISTS sources (
    id          SERIAL PRIMARY KEY,
    title       TEXT NOT NULL,
    url         TEXT NOT NULL UNIQUE,
    version     TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per chunk. Holds everything both searches need.
CREATE TABLE IF NOT EXISTS chunks (
    id          SERIAL PRIMARY KEY,
    source_id   INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    section     TEXT NOT NULL,
    -- Routing tag. A fixed set, so a typo fails loudly instead of
    -- silently creating a category that nothing ever searches.
    category    TEXT NOT NULL CHECK (category IN (
                    'tool_poisoning', 'excessive_agency', 'secrets_exposure', 'general')),
    owasp_id    TEXT,
    content     TEXT NOT NULL,
    -- Keyword search index, kept up to date by PostgreSQL itself.
    tsv         TSVECTOR GENERATED ALWAYS AS
                    (to_tsvector('english', section || ' ' || content)) STORED,
    -- 384 numbers from sentence-transformers all-MiniLM-L6-v2.
    embedding   VECTOR(384) NOT NULL
);

CREATE INDEX IF NOT EXISTS chunks_category_idx ON chunks (category);
CREATE INDEX IF NOT EXISTS chunks_tsv_idx      ON chunks USING GIN (tsv);

-- No vector index (HNSW or IVFFlat) on purpose. With a few hundred chunks,
-- an exact scan takes milliseconds, and approximate indexes can skip the
-- best match. Worth adding only if the knowledge base grows to many thousands.
