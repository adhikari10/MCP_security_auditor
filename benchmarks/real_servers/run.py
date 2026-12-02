"""Run each isolated public MCP reference server and save its audit report."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "test_servers" / "real_servers.json"
OUTPUT = Path(__file__).resolve().parent


def main() -> int:
    servers = json.loads(CONFIG.read_text(encoding="utf-8"))["mcpServers"]
    failures = []
    with tempfile.TemporaryDirectory(prefix="mcp-real-server-benchmark-") as temp_dir:
        temp = Path(temp_dir)
        for name, server in servers.items():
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
            print(f"{name}: saved {report_path.name} (exit {result.returncode})")
            if result.returncode:
                failures.append(name)
    if failures:
        print("Failed server audits: " + ", ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
