"""Read selected raw MCP tools/list records directly with the MCP SDK."""

import asyncio
import json
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "test_servers" / "real_servers.json"
TARGETS = {
    "filesystem": {"write_file"},
    "memory": {"delete_entities", "delete_observations", "delete_relations"},
}


def raw_tool_record(tool) -> dict:
    """Keep only fields present in the SDK-parsed tools/list JSON response."""
    return tool.model_dump(mode="json", by_alias=True, exclude_unset=True)


async def inspect_server(name: str, server: dict) -> list[dict]:
    parameters = StdioServerParameters(command=server["command"], args=server.get("args", []))
    with anyio.fail_after(30):
        async with stdio_client(parameters) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                response = await session.list_tools()

    tools = [raw_tool_record(tool) for tool in response.tools if tool.name in TARGETS[name]]
    found = {tool["name"] for tool in tools}
    missing = TARGETS[name] - found
    if missing:
        raise RuntimeError(f"{name} did not list expected tools: {', '.join(sorted(missing))}")
    return tools


async def main() -> None:
    servers = json.loads(CONFIG.read_text(encoding="utf-8"))["mcpServers"]
    for name in TARGETS:
        tools = await inspect_server(name, servers[name])
        print(json.dumps({"server": name, "tools": tools}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
