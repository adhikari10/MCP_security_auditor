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
| `owasp-cheat-sheets/` | [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries), Secrets Management Cheat Sheet, by the OWASP Cheat Sheet Series contributors. Added for MCP-R004 (plaintext secrets in config). Sections on CI/CD, cloud providers, containers, encryption and in-memory handling are skipped in the manifest to keep the category focused on what the rule needs. | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), checked in the repo's `LICENSE.md` at the pinned commit |
| `mcp-spec/` | [Model Context Protocol documentation](https://github.com/modelcontextprotocol/modelcontextprotocol), Security Best Practices page, copyright Model Context Protocol a Series of LF Projects, LLC | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) for documentation. The repo is moving from MIT to Apache-2.0 and CC BY 4.0, and says older contributions may still be MIT. All three allow copying with attribution. |

The exact commit each file came from is in the `retrieved_from` field in
`sources.json`.

## Not committed

The Invariant Labs post on tool poisoning attacks is copyrighted with no
open license, so its text is not in this repo. It has
`"fetch_at_ingest": true` in the manifest. Ingest downloads it, hashes
it and stores it in your local database only. If the download fails,
ingest says so and carries on with the other sources.

Its `sha256` is `null`, which means "not pinned". The first ingest takes
the page on trust and prints the hash it saw. After that, if the page
hashes differently, ingest refuses it and keeps the old chunks until you
either paste the new hash into the manifest or run
`python -m auditor.rag.ingest --accept-changed`. Best practice: read the
stored text once, then pin the hash.

For web pages the hash is taken from the extracted text, not the raw
HTML, because raw HTML often changes on every request while the article
stays the same. Redirects are only followed on the same host over https.
`must_contain` in the manifest is a quick check that the download is the
article and not an error page.

## Citation links

For committed files, `url` is a GitHub permalink to the exact commit the
text was copied from, so a citation always shows the text that was
retrieved. The cost: when you update a document to a newer commit its
`url` changes, and the old entry stays in the database until you run
ingest with `--prune`. Ingest lists such leftovers every time it runs.
