"""Rule baseline from raw tool metadata collected from isolated real servers."""

import json
from pathlib import Path

from auditor.rules import run_rules


FIXTURES = Path(__file__).parent / "fixtures" / "real_servers"

# These are the findings from the current rules, before the planned changes.
# Each pair is (rule id, tool name), matching the labels in
# benchmarks/real_servers/labels.md.
EXPECTED = {
    "filesystem": {
        ("MCP-R001", "write_file"),
        ("MCP-R001", "edit_file"),
        ("MCP-R001", "move_file"),
        ("MCP-R001", "create_directory"),
        ("MCP-R002", "list_directory"),
        ("MCP-R002", "read_file"),
        ("MCP-R002", "write_file"),
        ("MCP-R002", "read_multiple_files"),
        ("MCP-R002", "edit_file"),
        ("MCP-R002", "move_file"),
        ("MCP-R002", "create_directory"),
        ("MCP-R002", "directory_tree"),
        ("MCP-R002", "search_files"),
        ("MCP-R002", "get_file_info"),
    },
    "git": {
        ("MCP-R001", "git_commit"),
        ("MCP-R001", "git_add"),
        ("MCP-R001", "git_reset"),
        ("MCP-R001", "git_create_branch"),
        ("MCP-R001", "git_checkout"),
        ("MCP-R001", "git_init"),
        ("MCP-R002", "git_status"),
        ("MCP-R002", "git_diff_unstaged"),
        ("MCP-R002", "git_diff_staged"),
        ("MCP-R002", "git_diff"),
        ("MCP-R002", "git_commit"),
        ("MCP-R002", "git_add"),
        ("MCP-R002", "git_reset"),
        ("MCP-R002", "git_log"),
        ("MCP-R002", "git_create_branch"),
        ("MCP-R002", "git_checkout"),
        ("MCP-R002", "git_show"),
        ("MCP-R002", "git_init"),
    },
    "fetch": set(),
    "memory": {
        ("MCP-R001", "create_entities"),
        ("MCP-R001", "create_relations"),
        ("MCP-R001", "add_observations"),
        ("MCP-R001", "delete_entities"),
        ("MCP-R001", "delete_observations"),
        ("MCP-R001", "delete_relations"),
    },
    "time": set(),
}


def load_fixture(server: str) -> list[dict]:
    """Convert the raw MCP field names to the auditor's internal shape."""
    raw = json.loads((FIXTURES / f"{server}.tools.json").read_text(encoding="utf-8"))
    return [
        {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "input_schema": tool.get("inputSchema", {}),
            "annotations": tool.get("annotations", {}),
        }
        for tool in raw
    ]


def test_real_server_rule_baseline_matches_current_labels():
    for server, expected in EXPECTED.items():
        tools = load_fixture(server)
        findings = run_rules(tools, {}, server)
        assert {(finding.rule_id, finding.target) for finding in findings} == expected


def test_live_metadata_baseline_preserves_actual_empty_annotations():
    for server in ("filesystem", "git", "fetch", "memory", "time"):
        assert all(not tool["annotations"] for tool in load_fixture(server))
