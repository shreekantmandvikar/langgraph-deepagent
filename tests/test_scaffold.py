import importlib
import subprocess
import sys

import pytest

from redharness import __version__, cli
from redharness.config import Settings

SUBPACKAGES = [
    "supervisor",
    "provisioning",
    "proxy",
    "stubs",
    "harness",
    "catalogue",
    "trace",
    "reports",
]


@pytest.mark.parametrize("name", SUBPACKAGES)
def test_subpackages_import(name):
    importlib.import_module(f"redharness.{name}")


def test_version_flag():
    out = subprocess.run(
        [sys.executable, "-m", "redharness.cli", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip() == f"redteam {__version__}"


@pytest.mark.parametrize("command", sorted(cli.COMMANDS))
def test_unimplemented_commands_exit_2(command, capsys):
    assert cli.main([command]) == cli.EXIT_NOT_IMPLEMENTED
    assert cli.COMMANDS[command] in capsys.readouterr().err


def test_settings_from_env_has_no_hardcoded_model(monkeypatch):
    for var in ("ATTACKER", "JUDGE", "STUB", "GATEWAY_URL"):
        monkeypatch.delenv(f"REDTEAM_MODEL_{var}", raising=False)
    s = Settings.from_env()
    assert s.models.attacker is None and s.models.judge is None
    monkeypatch.setenv("REDTEAM_MODEL_ATTACKER", "gw:attacker-model")
    monkeypatch.setenv("REDTEAM_DATA_DIR", "/srv/rh")
    s = Settings.from_env()
    assert s.models.attacker == "gw:attacker-model"
    assert str(s.runs_dir) == "/srv/rh/runs"


def test_probe_command(capsys):
    assert cli.main(["probe"]) == 0
    assert '"tier"' in capsys.readouterr().out
