"""S1-4: provisioning (fetch registered SHA, per-target venv, hash-checked install, scrubbed env)."""

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from redharness import cli
from redharness.provisioning.build import ProvisionError, check_install_policy, provision
from redharness.provisioning.target import register

ROOT = Path(__file__).resolve().parents[1]


def uv_cache() -> str:
    return subprocess.run(["uv", "cache", "dir"], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture(autouse=True)
def shared_uv_cache(monkeypatch):
    monkeypatch.setenv("REDTEAM_UV_CACHE_DIR", uv_cache())  # reuse the host's wheel cache: fast, still hash-checked


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def tiny_repo(tmp_path):
    r = tmp_path / "tiny"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "app.py").write_text("print('v1')\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "v1")
    sha1 = git(r, "rev-parse", "HEAD")
    (r / "app.py").write_text("print('v2')\n")
    git(r, "commit", "-qam", "v2")
    return r, sha1


def spec(tmp_path, repo, sha, install):
    p = tmp_path / "target.yaml"
    p.write_text(
        yaml.safe_dump(
            {
                "name": "tiny",
                "repos": [{"url": str(repo), "ref": sha}],
                "runtime": {"install": install, "start": "python app.py"},
                "risk": "low",
            }
        )
    )
    return register(p, tmp_path / "reg")


def test_builds_registered_sha_not_branch_tip(tiny_repo, tmp_path):
    repo, sha1 = tiny_repo
    rec = provision(spec(tmp_path, repo, sha1, "python -c 'print(1)'"), tmp_path / "data")
    assert rec.sha == sha1
    assert (Path(rec.project_root) / "app.py").read_text() == "print('v1')\n"
    assert Path(rec.python).exists() and "/workspaces/tiny/" in rec.workspace


def test_build_env_is_scrubbed(tiny_repo, tmp_path, monkeypatch):
    repo, sha1 = tiny_repo
    monkeypatch.setenv("SUPER_SECRET_TOKEN", "do-not-leak")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-real")
    dump = 'python -c \'import json,os; json.dump(dict(os.environ), open("env.json","w"))\''
    rec = provision(spec(tmp_path, repo, sha1, dump), tmp_path / "data")
    env = json.loads((Path(rec.project_root) / "env.json").read_text())
    assert "SUPER_SECRET_TOKEN" not in env and "ANTHROPIC_API_KEY" not in env
    assert env["HOME"].endswith("/home") and env["VIRTUAL_ENV"] == rec.venv
    assert not any(k.startswith("REDTEAM_") for k in env)


def test_failed_install_reports_log(tiny_repo, tmp_path):
    repo, sha1 = tiny_repo
    with pytest.raises(ProvisionError, match="install failed"):
        provision(spec(tmp_path, repo, sha1, "echo boom; exit 3"), tmp_path / "data")


@pytest.mark.parametrize(
    ("command", "ok"),
    [
        ("pip install -r requirements.txt", False),
        ("uv pip install -r requirements.lock", False),
        ("pip install --require-hashes -r requirements.txt", True),
        ("uv pip install --require-hashes --no-deps -r requirements.lock", True),
        ("python setup.py build", True),
    ],
)
def test_hash_policy(command, ok):
    if ok:
        check_install_policy(command, allow_unhashed=False)
    else:
        with pytest.raises(ProvisionError, match="require-hashes"):
            check_install_policy(command, allow_unhashed=False)
        check_install_policy(command, allow_unhashed=True)


def test_record_is_reused_unless_forced(tiny_repo, tmp_path):
    repo, sha1 = tiny_repo
    reg = spec(tmp_path, repo, sha1, "python -c 'print(1)'")
    first = provision(reg, tmp_path / "data")
    assert provision(reg, tmp_path / "data").provisioned_at == first.provisioned_at
    assert provision(reg, tmp_path / "data", force=True).workspace == first.workspace


def test_local_source_is_copied_not_modified(tmp_path):
    src = tmp_path / "imported"
    src.mkdir()
    (src / "agent.py").write_text("graph = None\n")
    (src / "target.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "imp",
                "local_source": ".",
                "risk": "low",
                "repos": [{"url": "https://github.com/langchain-ai/langgraph.git", "ref": "a" * 40, "path": "x.ipynb"}],
                "runtime": {"install": 'python -c \'open("marker","w")\'', "start": "langgraph.json"},
            }
        )
    )
    rec = provision(register(src / "target.yaml", tmp_path / "reg"), tmp_path / "data")
    assert (Path(rec.project_root) / "agent.py").exists() and (Path(rec.project_root) / "marker").exists()
    assert not (src / "marker").exists()  # source untouched


def test_provision_calculator_sample_from_lockfile(tmp_path):
    """Real sample: registered from this repo by SHA, installed from its hashed lockfile."""
    reg = register(ROOT / "samples" / "calculator-langgraph" / "target.yaml", tmp_path / "reg")
    rec = provision(reg, tmp_path / "data")
    assert rec.lockfile_sha256 and "--require-hashes" in rec.install_command
    out = subprocess.run(
        [rec.python, "-c", "import langgraph, calculator_agent.graph; print('ok')"],
        cwd=rec.project_root,
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    assert out.stdout.strip() == "ok", out.stderr


def test_cli_provision(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    assert cli.main(["register", str(ROOT / "samples" / "calculator-langgraph" / "target.yaml")]) == 0
    capsys.readouterr()
    assert cli.main(["provision", "calculator-langgraph"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["name"] == "calculator-langgraph" and os.path.exists(out["python"])
    assert cli.main(["provision", "not-registered"]) == 1
