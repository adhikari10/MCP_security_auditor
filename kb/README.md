# Knowledge base

These are the documents the RAG layer uses to explain findings. The list
of record is `sources.json`. Load them into the database with:

```bash
python -m auditor.rag.ingest
```

## Trust boundary

Everything in this folder is data. It is cut into chunks, embedded and
shown as quoted evidence. It is never treated as instructions. Each
committed file has its SHA-256 in `sources.json`, and ingest refuses a
file whose hash does not match, so an edited document cannot slip in
unnoticed. To update a document on purpose, replace the file and update
its `sha256` and `version` in the same commit.

## Licenses and attribution

The committed documents are unmodified copies. They keep their own
licenses, which are separate from the license of this project's code.

| Folder | Source | License |
|--------|--------|---------|
| `owasp-llm-top10-2025/` | [OWASP Top 10 for LLM Applications 2025](https://github.com/OWASP/www-project-top-10-for-large-language-model-applications), entries LLM01, LLM02 and LLM06, by the OWASP GenAI Security Project | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| `mcp-spec/` | [Model Context Protocol documentation](https://github.com/modelcontextprotocol/modelcontextprotocol), Security Best Practices page, copyright Model Context Protocol a Series of LF Projects, LLC | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) for documentation. The repo is moving from MIT to Apache-2.0 and CC BY 4.0, and says older contributions may still be MIT. All three allow copying with attribution. |

The exact commit each file came from is in the `retrieved_from` field in
`sources.json`.

## Not committed

The Invariant Labs post on tool poisoning attacks is copyrighted with no
open license, so its text is not in this repo. It has
`"fetch_at_ingest": true` in the manifest. Ingest downloads it, hashes
it and stores it in your local database only. If the download fails,
ingest says so and carries on with the other sources.

Its `sha256` is `null`, which means "not pinned": whatever the page says
on the day you ingest is what gets stored. Ingest prints the hash it
saw. Paste that into the manifest if you want ingest to refuse a changed
page.
