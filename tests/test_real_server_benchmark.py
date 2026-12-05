import subprocess
import sys
from pathlib import Path

from benchmarks.real_servers.inspect_annotations import raw_tool_record
from benchmarks.real_servers.run import raw_tool_metadata, report_failed


def test_raw_tool_metadata_contains_name_description_schema_and_annotations():
    tools = [{
        "name": "write_file",
        "description": "Writes a file.",
        "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "other": "not saved",
    }]
    assert raw_tool_metadata(tools) == [{
        "name": "write_file",
        "description": "Writes a file.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    }]


def test_direct_sdk_record_preserves_present_annotations():
    class FakeSdkTool:
        def model_dump(self, **kwargs):
            assert kwargs == {"mode": "json", "by_alias": True, "exclude_unset": True}
            return {
                "name": "write_file",
                "inputSchema": {},
                "annotations": {"destructiveHint": True},
            }

    assert raw_tool_record(FakeSdkTool()) == {
        "name": "write_file",
        "inputSchema": {},
        "annotations": {"destructiveHint": True},
    }

def test_runner_treats_connection_failure_as_failed_audit():
    report = "Could not list tools (MCPError: Connection closed). No findings: none"
    assert report_failed(0, report)


def test_runner_treats_sudo_auth_failure_as_failed_audit():
    assert report_failed(0, "sudo: a terminal is required to authenticate")


def test_runner_accepts_successful_empty_audit():
    assert report_failed(0, "Tools found: 0\nNo findings: none")


def test_runner_rejects_report_without_a_tool_count():
    assert report_failed(0, "No findings: none")


def test_runner_accepts_successful_audit_with_tools():
    assert not report_failed(0, "Tools found: 2\nTotal findings: 0")


def test_runner_keeps_nonzero_exit_as_failure():
    assert report_failed(1, "Could not load configuration")


def test_runner_can_import_auditor_when_loaded_from_outside_repo(tmp_path):
    runner = Path(__file__).resolve().parents[1] / "benchmarks" / "real_servers" / "run.py"
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import runpy; runpy.run_path(%r)" % str(runner),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
