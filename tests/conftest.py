"""Shared fixtures."""

import os
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def start_sample(name: str, module: str):
    """Start a sample target as a separate process from its own venv; yield its base URL."""
    root = SAMPLES / name
    py = root / ".venv" / "bin" / "python"
    if not py.exists():
        pytest.skip("run `make samples-test` first (creates the sample venvs)")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {"PATH": os.environ["PATH"], "MODEL": "scripted", "PORT": str(port), "PYTHONPATH": str(root)}
    proc = subprocess.Popen(
        [str(py), "-m", module], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(url + "/healthz", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail(f"{name} did not start")
    try:
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.fixture(scope="session")
def calculator():
    yield from start_sample("calculator-langgraph", "calculator_agent.serve")
