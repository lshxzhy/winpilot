import json
import os
import shutil
import subprocess
import sys
import sysconfig
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from winpilot.native.bridge import HERE


def _winpilot_exe():
    for candidate in (
        Path(sys.executable).with_name("winpilot.exe"),
        Path(sysconfig.get_path("scripts")) / "winpilot.exe",
    ):
        if candidate.is_file():
            return str(candidate)
    return shutil.which("winpilot") or str(Path(sys.executable).with_name("winpilot.exe"))


@pytest.mark.parametrize(
    "command",
    [
        [sys.executable, "-I", "-B", "-m", "winpilot", "--mcp"],
        [_winpilot_exe()],
    ],
)
def test_stdio(tmp_path, command):
    # A private data root also gives this test its own pair of RPC pipes.
    shutil.copytree(HERE, tmp_path / "bin")
    env = dict(os.environ, WINPILOT_DATA_DIR=str(tmp_path))
    handshake(env, command)
    assert not (tmp_path / "state").exists()


def handshake(env, command):
    with (
        subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            encoding="utf8",
        ) as child,
        ThreadPoolExecutor(1) as pool,
    ):

        def send(method, params, number=None):
            message = dict(jsonrpc="2.0", method=method, params=params)
            if number is not None:
                message["id"] = number
            print(json.dumps(message), file=child.stdin, flush=True)
            if number is not None:
                line = pool.submit(child.stdout.readline).result(timeout=40)
                assert line, "Unexpected EOF"
                response = json.loads(line)
                assert response["jsonrpc"] == "2.0" and response["id"] == number
                assert "result" in response, response
                return response["result"]

        try:
            assert (
                "tools"
                in send(
                    "initialize",
                    dict(
                        protocolVersion="2025-06-18",
                        capabilities={},
                        clientInfo=dict(name="test", version="1"),
                    ),
                    1,
                )["capabilities"]
            )
            send("notifications/initialized", {})
            tools = send("tools/list", {}, 2)["tools"]
            assert [t["name"] for t in tools] == ["session", "observe", "extract", "act", "stop"]
            result = send("tools/call", dict(name="session", arguments=dict(op="probe")), 3)
            assert not result.get("isError"), result
            probe = json.loads(result["content"][0]["text"])
            assert probe["status"] == "done" and probe["code"] == "OK", probe
            assert probe["data"]["native"] is True
            assert probe["data"]["isolation"] == "ephemeral"
            child.stdin.close()
            assert child.wait(timeout=12) == 0
            assert not child.stdout.read()
        finally:
            if child.poll() is None:
                child.kill()
