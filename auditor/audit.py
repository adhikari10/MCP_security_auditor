"""
Run a full audit: connect to each server in a config, list its tools,
run the rule checks and the LLM check, and print the findings.
If the knowledge base is available, each finding also gets an explanation
with a fix and a cited source.

Usage (from the project root):
    python -m auditor.audit test_servers/test_config.json
    python -m auditor.audit test_servers/test_config.json --no-explain

--no-explain skips the explanation layer completely: no database
connection, no embedding model, no extra LLM calls. Useful for a quick
rule-only run or when the RAG stack is not set up.
"""

import asyncio
import sys

from auditor.client import list_target_tools, load_server_config
from auditor.llm_check import LLMResult, run_llm_checks
from auditor.rules import run_rules

try:
    from auditor.rag.explain import Explainer, format_explanations
except Exception as _rag_import_error:  # the RAG layer is optional, the audit is not
    Explainer = None
    _RAG_IMPORT_REASON = f"RAG layer could not be loaded: {type(_rag_import_error).__name__}"

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def print_report(server_name, tools, findings, error, llm: LLMResult, explanation_lines=None) -> None:
    print(f"\n=== Audit: {server_name} ===")
    if error:
        print(f"Could not list tools ({error}). Config checks still ran.")
    else:
        print(f"Tools found: {len(tools)}")

    if llm.skipped:
        print(f"LLM check: skipped ({llm.skipped}). Rule checks only.")
    elif llm.errors:
        print(f"LLM check: ran with {len(llm.errors)} error(s)")
        for e in llm.errors:
            print(f"    ! {e}")
    else:
        print("LLM check: ran")

    for f in sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity]):
        print(f"\n[{f.severity.upper()}] {f.rule_id}  {f.target}  ({f.source})")
        print(f"  {f.title}")
        for line in f.evidence:
            print(f"    - {line}")

    flagged = {f.target for f in findings}
    flagged.update(tool for finding in findings for tool in finding.affected_tools)
    clean = [t["name"] for t in tools if t["name"] not in flagged]
    if error:
        print("\nAUDIT INCOMPLETE: could not list tools")
    else:
        print(f"\nNo findings: {', '.join(clean) if clean else 'none'}")
    print(f"Total findings: {len(findings)}")

    if explanation_lines:
        print()
        for line in explanation_lines:
            print(line)


async def explain_safely(explainer, findings) -> list[str]:
    """Report lines for the explanation layer. Never raises.

    Runs after the findings are final and only reads them, so nothing in
    here can add, remove or change a finding.
    """
    if explainer is None:
        return [f"Explanations: skipped ({_RAG_IMPORT_REASON}). The findings above are complete without them."]
    try:
        return format_explanations(await explainer.explain(list(findings)))
    except Exception as e:
        return [f"Explanations: skipped (unexpected error: {type(e).__name__}). "
                "The findings above are complete without them."]


EXPLAIN_OFF = ["Explanations: off (--no-explain)."]


async def audit(config_path: str, explain: bool = True) -> int:
    # One explainer for the whole run, so the database connection and the
    # embedding model are opened once (and only if there is a finding).
    explainer = Explainer() if explain and Explainer is not None else None
    incomplete = False
    try:
        for name, entry in load_server_config(config_path).items():
            tools, error = [], None
            try:
                tools = await list_target_tools(entry["command"], entry.get("args", []))
            except TimeoutError:
                error = "timed out"
            except Exception as e:
                error = repr(e)
            if error:
                incomplete = True

            # Rules always run. Config checks don't even need a live server.
            findings = run_rules(tools, entry, name)

            # The LLM check is an extra layer. If it's skipped or fails,
            # the rule findings above still stand.
            llm = await run_llm_checks(tools) if tools else LLMResult(skipped="no tools to analyze")
            findings += llm.findings

            # Explanations come last and are optional. Database down, empty
            # knowledge base, no embedding model: the report says so and the
            # findings are untouched.
            if error:
                explanation_lines = ["Explanations: skipped (audit incomplete)"]
            else:
                explanation_lines = await explain_safely(explainer, findings) if explain else EXPLAIN_OFF

            print_report(name, tools, findings, error, llm, explanation_lines)
    finally:
        if explainer is not None:
            explainer.close()
    return 1 if incomplete else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    no_explain = "--no-explain" in args
    args = [a for a in args if a != "--no-explain"]
    if len(args) != 1:
        print("Usage: python -m auditor.audit <config.json> [--no-explain]")
        sys.exit(1)
    sys.exit(asyncio.run(audit(args[0], explain=not no_explain)))
