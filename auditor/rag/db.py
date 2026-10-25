"""
Database connection for the RAG layer.

Settings come from .env, the same file docker compose reads, so the
password is kept in one place and never in code.

Check the setup from the project root:
    python -m auditor.rag.db
"""

import os
import sys

import psycopg
from dotenv import load_dotenv

EXPECTED_TABLES = {"sources", "chunks"}
EMBEDDING_TYPE = "vector(384)"


def connect() -> psycopg.Connection:
    load_dotenv()
    password = os.getenv("POSTGRES_PASSWORD")
    if not password:
        raise RuntimeError("POSTGRES_PASSWORD is not set in .env")
    return psycopg.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "5433")),
        user=os.getenv("POSTGRES_USER", "auditor"),
        password=password,
        dbname=os.getenv("POSTGRES_DB", "auditor"),
        connect_timeout=5,
    )


def check_setup(conn: psycopg.Connection) -> list[str]:
    """Return a list of problems. An empty list means the database is ready."""
    problems = []
    with conn.cursor() as cur:
        cur.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
        if cur.fetchone() is None:
            problems.append("pgvector extension is not installed")

        cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
        tables = {row[0] for row in cur.fetchall()}
        for missing in sorted(EXPECTED_TABLES - tables):
            problems.append(f"table '{missing}' is missing")

        if "chunks" in tables:
            cur.execute(
                "SELECT format_type(atttypid, atttypmod) FROM pg_attribute "
                "WHERE attrelid = 'chunks'::regclass AND attname = 'embedding'"
            )
            row = cur.fetchone()
            if row is None or row[0] != EMBEDDING_TYPE:
                problems.append(f"chunks.embedding should be {EMBEDDING_TYPE}, found {row[0] if row else 'nothing'}")
    return problems


def main() -> int:
    try:
        conn = connect()
    except Exception as e:
        print(f"Could not connect: {e}")
        print("Is the container running? Try: docker compose up -d")
        return 1

    with conn:
        with conn.cursor() as cur:
            cur.execute("SHOW server_version")
            pg_version = cur.fetchone()[0]
            cur.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            row = cur.fetchone()
        print(f"Connected. PostgreSQL {pg_version}, pgvector {row[0] if row else 'not installed'}")

        problems = check_setup(conn)
    if problems:
        print("Setup problems:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("Database is ready for the RAG layer.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
