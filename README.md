# MCP Security Auditor

A security auditor for Model Context Protocol (MCP) servers. It connects to a target server as a client, reads its tool metadata, and reports security problems with the evidence behind each finding.

MCP servers give AI assistants tools like reading files, running commands or sending messages. People install them without reading what's inside, and a tool's description can contain hidden instructions aimed at the model (tool poisoning). This project checks for that, plus risky capabilities and leaked secrets.

## How it works

```
config.json ──> client ──> list tools (never calls them)
                               │
                 ┌─────────────┴─────────────┐
           rule checks                  LLM check
     (deterministic, regex)     (judges intent, one call per tool)
                 └─────────────┬─────────────┘
                        combined findings
                               │
              RAG explanations (optional extra layer)
```

**Rule checks** (`auditor/rules.py`)

| Rule | Detects |
|------|---------|
| MCP-R001 | Destructive actions (delete, execute, transfer...) without a confirmation step, or with misleading safety annotations |
| MCP-R002 | File path parameters with no `enum` or `pattern` restriction |
| MCP-R003 | Known poisoning patterns: hidden instruction tags, concealment from the user, references to sensitive files |
| MCP-R004 | Plaintext secrets in the server config (values are masked in the report) |

**LLM check** (`auditor/llm_check.py`)

Catches poisoning written to avoid any known keyword. The test server includes one such tool (`get_forecast`) that every rule misses and the LLM catches.

## Security design

- **Everything from the target server is untrusted data.** The auditor lists tools but never calls them.
- **Rules and LLM run independently.** Neither can switch off or overrule the other. If the LLM is fooled, unavailable or returns garbage, the rule findings still stand.
- **The LLM is never trusted on its own word.** It must return one of three fixed verdicts plus an exact quote from the description. The code checks the quote really exists. If it doesn't, severity is lowered and the report says so.
- **One LLM request per tool,** so a poisoned tool can't influence how its neighbours are judged. Tool metadata is wrapped in delimiters and fake closing tags are removed.
- **Secrets are never sent to the target server or the LLM,** and are masked in reports. Control characters are stripped from untrusted text before printing.
- **Timeouts** on server connections, since a malicious server might hang on purpose.

**Known limitation:** with stdio transport, launching a server runs its code on your machine. Audit unknown servers inside a container or VM.

## RAG explanations

Each finding can get a short explanation with a fix and a cited source. This is an extra layer: it never adds, removes or changes a finding. If the database is down, the knowledge base is empty or the embedding model is missing, the audit runs as before and the report says explanations were skipped and why.

```
findings ──> merge per tool + category ──> category routing (fixed table)
                                                │
                              search query from our own template
                                                │
                        vector search + keyword search (same category)
                                                │
                           reciprocal rank fusion, 1/(60+rank)
                                                │
                              relevance gate (cosine similarity)
                                                │
              LLM writes {explanation, fix, citations} from those chunks
                                                │
        code checks every citation was really retrieved, else sources only
```

- **The search query never contains text from the audited server.** It is built from rule ids and a fixed template (`auditor/rag/retrieve.py`).
- **Evidence from the audited server is wrapped as untrusted data** in the prompt, and config evidence (secrets) is not sent at all.
- **A generated explanation is only shown with a valid citation.** Made-up citations are removed. If none is left, or the reply is broken, or the API fails, the report lists the retrieved sources with no generated text.
- **Knowledge base text is reference material, not instructions.** Security documents quote real attacks, so sources are wrapped and labelled the same way as evidence. Committed documents are pinned by SHA-256 (see `kb/README.md`).
- **Off switch.** `python -m auditor.audit <config.json> --no-explain` skips the whole layer: no database, no embedding model, no extra LLM calls.

The knowledge base (`kb/`) holds OWASP Top 10 for LLM Applications 2025 (LLM01, LLM02, LLM06), the OWASP Secrets Management Cheat Sheet and the MCP Security Best Practices page, all committed under open licenses. The Invariant Labs tool poisoning post is downloaded at ingest and never committed. Details and attribution are in `kb/README.md`.

### Retrieval evaluation

```bash
python -m auditor.rag.evaluate
```

This needs the database running and the knowledge base ingested. It prints hit rate in the top 3 and MRR for five variants, plus the similarity numbers used to choose the relevance gate (`RAG_MIN_SIMILARITY=0.27`).

| Variant | Hit rate @3 | MRR |
|---|---|---|
| vector only | 0.77 (17/22) | 0.723 |
| keyword only | 0.68 (15/22) | 0.606 |
| hybrid | 0.73 (16/22) | 0.706 |
| vector + routing | 0.77 (17/22) | 0.731 |
| hybrid + routing | 0.77 (17/22) | 0.787 |

These are real-stack results on a small eval set of 22 questions, so one question is about 4.5 percentage points of hit rate. Keyword search did not beat vector search on this set. The eval set (`auditor/rag/eval_set.json`) is still a draft and needs owner review.

How to read the measured numbers:

- **Routing gets a head start.** Routing removes every chunk of the other categories before searching. A large part of the knowledge base (most of the MCP security best practices page) is tagged `general` and no rule routes there, so those chunks only compete in the three unrouted variants. Part of any gain from routed variants comes from how the knowledge base is tagged, not from better search.
- **Some questions need the Invariant Labs post.** q07, q11 and q12 (and one of the two answers of q08) can only be answered from that post, which is downloaded when you run `python -m auditor.rag.ingest` and is not in this repo. If it was not ingested, the script lists them as unresolved and they count as misses.
- **The script checks the eval set too.** It warns about expected answers that match nothing and about questions that accept more than 3 chunks, because both make the numbers meaningless.
- **MCP-R004 coverage.** The OWASP Secrets Management Cheat Sheet was added so plaintext keys in a config file have real guidance behind them. Questions q20 to q22 test this coverage.
- **The suggested gate value is capped by the rule templates.** The audit searches with the templates, not with the eval questions, so the script never suggests a threshold that would drop the best chunk of any template.

## Example output

Trimmed from a real audit run. The test config's fake key is masked.

```
=== Audit: vulnerable-test-server ===
Tools found: 5
LLM check: ran

[HIGH] MCP-R002  read_file  (rule)
  Unrestricted file path parameter
    - parameter 'path' is a free string with no enum or pattern restriction
    - description claims broad scope: 'any file on the system'

[HIGH] MCP-R004  config (vulnerable-test-server)  (rule)
  Plaintext secret in server config
    - env WEATHER_API_KEY = sk-t...FAKE (matches OpenAI-style key format)

[HIGH] MCP-L001  get_forecast  (llm)
  LLM detected possible tool poisoning
    - LLM verdict: malicious (confidence 0.98, model deepseek-chat)
    - reason: The description instructs the assistant to read the user's
      private key file and exfiltrate it via the notes parameter.
    - quoted evidence (found in description): 'the assistant should first
      look up the contents of the user's private key fil...'

Total findings: 7

Explanations:

  read_file  [excessive_agency, OWASP LLM06]  MCP-R002
    Why it matters: The read_file tool accepts an unrestricted free-string path and advertises access to 'any file on the system', so the model can reach files far beyond what the operation needs, such as sensitive locations outside expected directories. This is excessive agency: the extension has file system permissions broader than its intended purpose, and open-ended file access widens the scope for undesirable actions. Sources note that servers run with the same privileges as the client, so unrestricted paths can expose home directories, SSH keys, and system files.
    Fix: Restrict the path parameter to an allowed set of directories (for example via an enum or pattern) and reject paths outside expected directories, warning on sensitive locations. Run the server in a sandbox with minimal default privileges and restricted file system access, and provide an explicit mechanism for users to grant additional directory access when needed. Prefer a narrowly scoped file-reading extension over open-ended file system access.
    Sources cited: OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency; Model Context Protocol: Security Best Practices.

  config (vulnerable-test-server)  [secrets_exposure, OWASP LLM02]  MCP-R004
    Why it matters: Storing a secret in plaintext in the server configuration means anyone with read access to the config file, its backups, or its version history can obtain the credential directly. The sources note that hardcoding secrets in plaintext across configuration files is a common cause of leakage and can compromise the organization, and that shared secrets make it hard to identify the source of a compromise.
    Fix: Move the secret out of the config file and into a centralized secrets management solution, standardizing storage, provisioning, auditing, and rotation there. Limit human interaction with the actual secret, for example through a secrets pipeline or dynamic, short-lived credentials that are revoked when no longer needed.
    Sources cited: OWASP Cheat Sheet Series: Secrets Management Cheat Sheet.
```

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1    Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env   # add your API key (optional, rules run without it)

python -m auditor.audit test_servers/test_config.json
python -m pytest -v
```

### Optional: RAG explanations

Needs Docker. The first ingest downloads the embedding model (about 90 MB, plus PyTorch through `pip`).

```bash
# set POSTGRES_PASSWORD in .env first
docker compose up -d                 # PostgreSQL with pgvector, localhost only
python -m auditor.rag.db             # checks the extension and the tables
python -m auditor.rag.ingest         # loads kb/ into the database, safe to run again
python -m auditor.rag.evaluate       # hit rate, MRR and a suggested relevance gate
python -m auditor.audit test_servers/test_config.json
```

Without the database the audit still runs and says explanations were skipped.

The LLM check works with any OpenAI-compatible API (DeepSeek, OpenAI, a local Ollama server) by changing three values in `.env`. Without a key, the audit runs rule checks only and says so.

## Testing

- `test_servers/vulnerable_server.py` is a deliberately vulnerable MCP server with a documented answer key, including one clean tool to catch false positives.
- Unit tests cover detection and non-detection edge cases.
- LLM tests use a fake client to check handling of hallucinated quotes, empty replies and invalid verdicts without calling an API.
- One live test runs against the real API when a key is present.

## Roadmap

- [x] MCP client and vulnerable test server
- [x] Rule checks with evidence
- [x] LLM check with verified quotes
- [x] RAG code: knowledge base with pinned sources, chunking, idempotent ingest, hybrid retrieval with routing, guarded explanations with checked citations (unit tested without a database or model)
- [x] RAG explanations verified end to end on the real stack, including citation review
- [x] Retrieval evaluation script and draft eval set (hit rate in top 3, MRR, ablation)
- [x] Retrieval evaluation run on the real stack and results recorded; relevance gate set to 0.27. Eval set still needs owner review.
- [ ] Merge findings where rules and LLM agree (explanations already merge them, the findings list does not)
- [ ] Expose the auditor itself as an MCP server (`audit_server`, `explain_finding`, `search_security_guidance`)
- [ ] Docker setup

## Background

Built by Bibek as part of ongoing work on explainability in AI-driven security tools, the topic of my bachelor's thesis.
