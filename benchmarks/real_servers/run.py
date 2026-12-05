"""Run each isolated public MCP reference server and save its audit report."""

import asyncio
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.client import list_target_tools

CONFIG = ROOT / "test_servers" / "real_servers.json"
OUTPUT = Path(__file__).resolve().parent
FAILURE_MARKERS = (
    "Could not list tools",
    "sudo: a terminal is required",
    "sudo: a password is required",
)


def report_failed(returncode: int, report_text: str) -> bool:
    """The audit CLI can return zero after an MCP startup failure."""
    tool_count = re.search(r"^Tools found: (\d+)$", report_text, re.MULTILINE)
    return (
        returncode != 0
        or any(marker in report_text for marker in FAILURE_MARKERS)
        or tool_count is None
        or int(tool_count.group(1)) == 0
    )


def raw_tool_metadata(tools: list[dict]) -> list[dict]:
    """Keep the advertised metadata needed to review benchmark labels."""
    return [
        {
            "name": tool["name"],
            "description": tool["description"],
            "inputSchema": tool["input_schema"],
            "annotations": tool["annotations"],
        }
        for tool in tools
    ]


def main() -> int:
    servers = json.loads(CONFIG.read_text(encoding="utf-8"))["mcpServers"]
    failures = []
    with tempfile.TemporaryDirectory(prefix="mcp-real-server-benchmark-") as temp_dir:
        temp = Path(temp_dir)
        for name, server in servers.items():
            tools_path = OUTPUT / f"{name}.tools.json"
            try:
                tools = asyncio.run(
                    list_target_tools(server["command"], server.get("args", []))
                )
            except Exception as error:
                failed_path = OUTPUT / f"{name}.failed.txt"
                failed_path.write_text(
                    f"Tool metadata collection failed: {type(error).__name__}: {error}\n",
                    encoding="utf-8",
                )
                print(f"{name}: metadata collection failed; saved {failed_path.name}")
                failures.append(name)
                continue
            tools_path.write_text(
                json.dumps(raw_tool_metadata(tools), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            print(f"{name}: saved {tools_path.name}")

            config = temp / f"{name}.json"
            config.write_text(
                json.dumps({"mcpServers": {name: server}}, indent=2) + "\n",
                encoding="utf-8",
            )
            report_path = OUTPUT / f"{name}.txt"
            with report_path.open("w", encoding="utf-8") as report:
                result = subprocess.run(
                    [sys.executable, "-m", "auditor.audit", str(config)],
                    cwd=ROOT,
                    stdout=report,
                    stderr=subprocess.STDOUT,
                    check=False,
                )
            report_text = report_path.read_text(encoding="utf-8")
            if report_failed(result.returncode, report_text):
                failed_path = OUTPUT / f"{name}.failed.txt"
                report_path.replace(failed_path)
                print(f"{name}: audit failed; saved diagnostic as {failed_path.name}")
                failures.append(name)
            else:
                print(f"{name}: saved {report_path.name}")
    if failures:
        print("Failed server audits: " + ", ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
