from contextlib import asynccontextmanager
from types import SimpleNamespace
import sys

import pytest

import auditor.client as client
from auditor.client import resolve_server_command


@pytest.mark.parametrize("command", ["python", "python3"])
def test_python_command_uses_the_current_interpreter(command):
    assert resolve_server_command(command) == sys.executable


@pytest.mark.parametrize("command", ["python.exe", ".venv/Scripts/python.exe", "/usr/bin/python3.12"])
def test_other_commands_are_preserved(command):
    assert resolve_server_command(command) == command


@pytest.mark.anyio
async def test_list_target_tools_preserves_sdk_annotations(monkeypatch):
    annotations = {"destructiveHint": True, "readOnlyHint": False}

    class FakeAnnotations:
        def model_dump(self, exclude_none):
            assert exclude_none is True
            return annotations

    class FakeSession:
        def __init__(self, read, write):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def initialize(self):
            pass

        async def list_tools(self):
            tool = SimpleNamespace(
                name="write_file",
                description="Overwrite a file.",
                input_schema={"type": "object", "properties": {}},
                annotations=FakeAnnotations(),
            )
            return SimpleNamespace(tools=[tool])

    @asynccontextmanager
    async def fake_stdio_client(params):
        yield object(), object()

    monkeypatch.setattr(client, "ClientSession", FakeSession)
    monkeypatch.setattr(client, "stdio_client", fake_stdio_client)

    tools = await client.list_target_tools("python", ["server.py"])

    assert tools[0]["annotations"] == annotations
