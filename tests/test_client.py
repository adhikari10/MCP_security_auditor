import sys

import pytest

from auditor.client import resolve_server_command


@pytest.mark.parametrize("command", ["python", "python3"])
def test_python_command_uses_the_current_interpreter(command):
    assert resolve_server_command(command) == sys.executable


@pytest.mark.parametrize("command", ["python.exe", ".venv/Scripts/python.exe", "/usr/bin/python3.12"])
def test_other_commands_are_preserved(command):
    assert resolve_server_command(command) == command
