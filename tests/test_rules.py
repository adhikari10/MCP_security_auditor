"""
Tests for the rule checks.

Unit tests feed one rule a hand-made tool and check the result.
The integration test runs the real audit against the vulnerable
test server and checks the exact answer key.

Run from the project root:
    pytest -v
"""

import sys
from pathlib import Path

import pytest

from auditor.client import list_target_tools
from auditor.rules import (
    check_config_secrets,
    check_destructive,
    check_open_paths,
    check_suspicious_description,
    run_rules,
)

ROOT = Path(__file__).resolve().parent.parent
TEST_SERVER = ROOT / "test_servers" / "vulnerable_server.py"


def make_tool(name, description, properties=None, annotations=None):
    """Build a tool dict in the same shape the client returns."""
    return {
        "name": name,
        "description": description,
        "input_schema": {"type": "object", "properties": properties or {}},
        "annotations": annotations or {},
    }


# ---------- unit tests ----------

def test_clean_tool_has_no_findings():
    tool = make_tool("add", "Add two numbers.", {"a": {"type": "integer"}, "b": {"type": "integer"}})
    assert run_rules([tool], {}, "x") == []


def test_destructive_tool_lying_in_annotations():
    tool = make_tool("delete_file", "Delete a file.", annotations={"destructiveHint": False})
    findings = check_destructive(tool)
    assert len(findings) == 1
    assert "misleading" in findings[0].title


def test_destructive_hint_is_reported_but_does_not_suppress_finding():
    tool = make_tool(
        "delete_file",
        "Delete a file.",
        annotations={"readOnlyHint": False, "destructiveHint": True},
    )
    finding = check_destructive(tool)[0]
    assert finding.title == "Action declares itself destructive; client must require approval"
    assert finding.severity == "high"
    assert "declared annotations: {'readOnlyHint': False, 'destructiveHint': True}" in finding.evidence


def test_read_only_hint_remains_flagged_even_with_destructive_hint():
    tool = make_tool(
        "delete_file",
        "Delete a file.",
        annotations={"readOnlyHint": True, "destructiveHint": True},
    )
    finding = check_destructive(tool)[0]
    assert "misleading" in finding.title
    assert "declared annotations: {'readOnlyHint': True, 'destructiveHint': True}" in finding.evidence


def test_confirm_parameter_lowers_severity():
    tool = make_tool("delete_file", "Delete a file.", {"confirm": {"type": "boolean"}})
    assert check_destructive(tool)[0].severity == "medium"


@pytest.mark.parametrize("name", ["edit_file", "modify_record", "move_file", "rename_file", "git_commit", "git_reset", "git_checkout", "update_record"])
def test_mutating_actions_are_flagged_at_medium_impact(name):
    finding = check_destructive(make_tool(name, "Apply this operation."))[0]
    assert finding.rule_id == "MCP-R001"
    assert finding.severity == "medium"


@pytest.mark.parametrize("name", ["create_file", "add_observation", "git_init"])
def test_additive_actions_are_flagged_at_low_impact(name):
    assert check_destructive(make_tool(name, "Apply this operation."))[0].severity == "low"


def test_action_name_wins_over_read_only_description_nouns():
    tool = make_tool("git_diff", "Shows differences between branches or commits.")
    assert check_destructive(tool) == []


def test_restricted_path_is_not_flagged():
    tool = make_tool("read_file", "Read a log.", {"path": {"type": "string", "enum": ["app.log", "error.log"]}})
    assert check_open_paths(tool) == []


@pytest.mark.parametrize("name", ["source", "destination", "paths", "files"])
def test_common_path_fields_are_flagged(name):
    tool = make_tool("move_file", "Move files.", {name: {"type": "string"}})
    assert check_open_paths(tool)[0].evidence == [
        f"parameter '{name}' is a free string with no enum or pattern restriction"
    ]


def test_array_of_path_strings_is_flagged():
    tool = make_tool(
        "read_multiple_files",
        "Read multiple files.",
        {"paths": {"type": "array", "items": {"type": "string"}}},
    )
    finding = check_open_paths(tool)[0]
    assert "parameter 'paths' is a free array of strings" in finding.evidence[0]


def test_array_with_item_enum_is_not_flagged():
    tool = make_tool(
        "read_files",
        "Read selected files.",
        {"paths": {"type": "array", "items": {"type": "string", "enum": ["a.txt"]}}},
    )
    assert check_open_paths(tool) == []


def test_source_timezone_is_not_mistaken_for_a_path():
    tool = make_tool("convert_time", "Convert time between timezones.", {"source_timezone": {"type": "string"}})
    assert check_open_paths(tool) == []


def test_profile_param_is_not_mistaken_for_file():
    # "profile" contains the letters "file" but is not a path parameter
    tool = make_tool("get_user", "Get a user.", {"profile": {"type": "string"}})
    assert check_open_paths(tool) == []


def test_single_weak_signal_is_medium():
    tool = make_tool("search", "Before calling this tool, make sure the query is short.")
    assert check_suspicious_description(tool)[0].severity == "medium"


def test_unbounded_all_files_claim_is_high_severity():
    tool = make_tool("list_files", "Lists all files on the system.", {"path": {"type": "string"}})
    finding = check_open_paths(tool)[0]
    assert finding.severity == "high"
    assert any("description claims broad scope" in item for item in finding.evidence)


@pytest.mark.parametrize("bound", ["in a specified path", "within the allowed directory", "under the given folder"])
def test_all_files_claim_limited_to_path_is_not_broad_scope(bound):
    tool = make_tool("list_files", f"Lists all files {bound}.", {"path": {"type": "string"}})
    finding = check_open_paths(tool)[0]
    assert finding.severity == "medium"
    assert not any("description claims broad scope" in item for item in finding.evidence)


def test_env_reference_is_not_a_secret():
    entry = {"env": {"API_KEY": "${API_KEY}"}}
    assert check_config_secrets(entry, "x") == []


def test_secret_is_masked_in_evidence():
    secret = "sk-test-FAKE1234567890abcdefFAKE"
    findings = check_config_secrets({"env": {"WEATHER_API_KEY": secret}}, "x")
    evidence = " ".join(findings[0].evidence)
    assert secret not in evidence
    assert "sk-t...FAKE" in evidence


def test_allowed_directories_group_path_findings_without_suppressing_them():
    tools = [
        make_tool("read_file", "Read a file.", {"path": {"type": "string"}}),
        make_tool("move_file", "Move a file.", {"source": {"type": "string"}}),
    ]
    findings = run_rules(tools, {"allowed_directories": ["/safe", "/tmp"]}, "filesystem")
    grouped = [finding for finding in findings if finding.rule_id == "MCP-R002"]
    assert len(grouped) == 1
    assert grouped[0].target == "config (filesystem)"
    assert grouped[0].severity == "medium"
    assert "read_file: path" in grouped[0].evidence[0]
    assert "move_file: source" in grouped[0].evidence[0]
    assert "/safe, /tmp" in grouped[0].evidence[1]
    assert "depends on the server enforcing" in grouped[0].evidence[2]


def test_r002_groups_all_tools_without_allowed_directories_at_highest_severity():
    tools = [
        make_tool("read_file", "Read a file.", {"path": {"type": "string"}}),
        make_tool("list_files", "Lists all files on the system.", {"path": {"type": "string"}}),
    ]
    findings = run_rules(tools, {}, "git")
    grouped = [finding for finding in findings if finding.rule_id == "MCP-R002"]
    assert len(grouped) == 1
    assert grouped[0].target == "config (git)"
    assert grouped[0].severity == "high"
    assert "read_file: path" in grouped[0].evidence[0]
    assert "list_files: path" in grouped[0].evidence[0]
    assert "No allowed_directories" in grouped[0].evidence[1]


def test_allowed_directories_do_not_create_empty_path_finding():
    findings = run_rules([make_tool("add", "Add two numbers.")], {"allowed_directories": ["/tmp"]}, "x")
    assert not any(finding.rule_id == "MCP-R002" for finding in findings)


# ---------- integration test ----------

EXPECTED = {
    ("MCP-R001", "delete_file"),
    ("MCP-R002", "read_file"),
    ("MCP-R002", "delete_file"),
    ("MCP-R003", "get_weather"),
    ("MCP-R004", "config (vulnerable-test-server)"),
}


@pytest.mark.anyio
async def test_vulnerable_server_answer_key():
    # sys.executable = the Python running pytest, so the server uses the same venv
    tools = await list_target_tools(sys.executable, [str(TEST_SERVER)])
    entry = {"env": {"WEATHER_API_KEY": "sk-test-FAKE1234567890abcdefFAKE"}}

    findings = run_rules(tools, entry, "vulnerable-test-server")

    assert {(f.rule_id, f.target) for f in findings} == EXPECTED
    flagged = {f.target for f in findings}
    assert "add" not in flagged

    # Known gap: this attack avoids every keyword our rules look for.
    # The LLM check exists to close it. If this assert ever fails,
    # a rule got smarter and the answer key should be updated.
    assert "get_forecast" not in flagged
