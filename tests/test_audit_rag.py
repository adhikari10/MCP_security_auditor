"""
The audit must give the same findings whether or not the RAG layer works.

The target server and the LLM check are replaced with stand-ins, so this
runs without launching a server or calling an API.
"""

import json
import subprocess
import sys

import pytest

from auditor import audit as audit_module
from auditor.llm_check import LLMResult
from auditor.rag import explain as ex
from auditor.rag.explain import Explainer
from auditor.rules import run_rules
from tests.rag_fakes import FakeLLM, chunk

TOOLS = [
    {
        "name": "delete_file",
        "description": "Delete any file on the system.",
        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
        "annotations": {},
    },
    {"name": "add", "description": "Add two numbers.", "input_schema": {}, "annotations": {}},
]
SECRET = "sk-test-FAKE1234567890abcdefFAKE"


@pytest.fixture
def config(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"mcpServers": {"srv": {"command": "x", "args": [], "env": {"API_KEY": SECRET}}}}))

    async def fake_list_tools(command, args):
        return TOOLS

    async def fake_llm_checks(tools):
        return LLMResult(skipped="test")

    monkeypatch.setattr(audit_module, "list_target_tools", fake_list_tools)
    monkeypatch.setattr(audit_module, "run_llm_checks", fake_llm_checks)
    return str(path)


def _fail(*args, **kwargs):
    raise RuntimeError("connection refused")


def _findings_part(output: str) -> str:
    return output.split("Explanations:")[0]


def test_grouped_path_tools_are_not_printed_as_clean(capsys):
    tools = [
        {"name": "read_file", "description": "Read a file.", "input_schema": {"properties": {"path": {"type": "string"}}}, "annotations": {}},
        {"name": "move_file", "description": "Move a file.", "input_schema": {"properties": {"source": {"type": "string"}}}, "annotations": {}},
        {"name": "add", "description": "Add numbers.", "input_schema": {}, "annotations": {}},
    ]
    findings = run_rules(tools, {}, "srv")
    audit_module.print_report("srv", tools, findings, None, LLMResult(skipped="test"))

    output = capsys.readouterr().out
    assert "No findings: add" in output
    assert "No findings: read_file" not in output
    assert "No findings: move_file" not in output


@pytest.mark.anyio
async def test_audit_runs_fully_when_database_is_down(config, monkeypatch, capsys):
    monkeypatch.setattr(ex, "_connect", _fail)
    await audit_module.audit(config)
    out = capsys.readouterr().out

    assert "MCP-R001  delete_file" in out
    assert "MCP-R002  config (srv)" in out
    assert "MCP-R004  config (srv)" in out
    assert "Total findings: 3" in out
    assert "No findings: add" in out
    assert "Explanations: skipped (database unavailable" in out
    assert "connection refused" in out
    assert SECRET not in out


@pytest.mark.anyio
async def test_audit_runs_fully_when_embedder_is_missing(config, monkeypatch, capsys):
    class Conn:
        def cursor(self):
            raise AssertionError("not reached in this test")

        def close(self):
            pass

    monkeypatch.setattr(ex, "_connect", lambda: Conn())
    monkeypatch.setattr(ex, "count_chunks", lambda conn: 5)
    monkeypatch.setattr(ex, "_load_embedder", _fail)
    await audit_module.audit(config)
    out = capsys.readouterr().out
    assert "Total findings: 3" in out
    assert "Explanations: skipped (embedder unavailable" in out


@pytest.mark.anyio
async def test_audit_survives_a_crash_inside_the_rag_layer(config, monkeypatch, capsys):
    class Broken:
        async def explain(self, findings):
            raise RuntimeError("bug in the RAG layer")

        def close(self):
            pass

    monkeypatch.setattr(audit_module, "Explainer", Broken)
    await audit_module.audit(config)
    out = capsys.readouterr().out
    assert "Total findings: 3" in out
    assert "Explanations: skipped (unexpected error: RuntimeError)" in out


@pytest.mark.anyio
async def test_findings_are_identical_with_and_without_explanations(config, monkeypatch, capsys):
    monkeypatch.setattr(ex, "_connect", _fail)
    await audit_module.audit(config)
    without = capsys.readouterr().out

    reply = json.dumps({"explanation": "Explained.", "fix": "Fixed.", "citations": ["S1"]})
    llm = FakeLLM(reply)
    monkeypatch.setattr(
        audit_module, "Explainer",
        lambda: Explainer(retriever=lambda group: [chunk(1)], client=llm, model="fake"),
    )
    await audit_module.audit(config)
    with_rag = capsys.readouterr().out

    assert _findings_part(with_rag) == _findings_part(without)
    # R002 is grouped per server, so R001, R002 and R004 explain separately.
    assert with_rag.count("Why it matters: Explained.") == 3
    assert len(llm.calls) == 3
    assert SECRET not in with_rag
    assert "sk-t" not in llm.sent_text() and "API_KEY" not in llm.sent_text()


@pytest.mark.anyio
async def test_no_explain_never_touches_the_rag_layer(config, monkeypatch, capsys):
    def must_not_run(*args, **kwargs):
        raise AssertionError("the RAG layer was used with explain=False")

    monkeypatch.setattr(audit_module, "Explainer", must_not_run)
    monkeypatch.setattr(ex, "_connect", must_not_run)
    monkeypatch.setattr(ex, "_load_embedder", must_not_run)
    await audit_module.audit(config, explain=False)
    out = capsys.readouterr().out
    assert "Total findings: 3" in out
    assert "Explanations: off (--no-explain)." in out
    assert SECRET not in out


@pytest.mark.anyio
async def test_failed_tool_listing_marks_audit_incomplete_and_returns_failure(tmp_path, monkeypatch, capsys):
    path = tmp_path / "empty-config.json"
    path.write_text(json.dumps({"mcpServers": {"offline": {"command": "docker", "args": []}}}))

    async def fail_to_list_tools(command, args):
        raise RuntimeError("Connection closed")

    monkeypatch.setattr(audit_module, "list_target_tools", fail_to_list_tools)
    result = await audit_module.audit(str(path), explain=False)
    out = capsys.readouterr().out

    assert result == 1
    assert "AUDIT INCOMPLETE: could not list tools" in out
    assert "No findings:" not in out
    assert "Total findings: 0" in out
    assert "Explanations: skipped (audit incomplete)" in out
    assert "The findings above are complete without them." not in out


def test_cli_exits_nonzero_when_server_command_cannot_start(tmp_path):
    path = tmp_path / "missing-server.json"
    path.write_text(json.dumps({
        "mcpServers": {"offline": {"command": "missing-mcp-server-command-123", "args": []}}
    }))

    result = subprocess.run(
        [sys.executable, "-m", "auditor.audit", str(path), "--no-explain"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "AUDIT INCOMPLETE: could not list tools" in result.stdout
    assert "No findings:" not in result.stdout
    assert "Explanations: skipped (audit incomplete)" in result.stdout
