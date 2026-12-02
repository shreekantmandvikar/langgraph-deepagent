"""S1-3: target.yaml model and registration (SHA pinning, mutable-ref rejection)."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from redharness import cli
from redharness.provisioning.target import RegistrationError, load_registration, load_spec, register

ROOT = Path(__file__).resolve().parents[1]


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "agent-repo"
    (r / "agent").mkdir(parents=True)
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "agent" / "app.py").write_text("print('hi')\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "one")
    git(r, "tag", "v1.0")
    git(r, "tag", "-a", "v1.1", "-m", "annotated")
    return r


def write_spec(tmp_path, **repo):
    spec = {"name": "demo-agent", "repos": [repo], "runtime": {"start": "python app.py"}, "risk": "low"}
    p = tmp_path / "target.yaml"
    p.write_text(yaml.safe_dump(spec))
    return p


def test_sha_ref_registered_as_is(repo, tmp_path):
    sha = git(repo, "rev-parse", "HEAD")
    reg = register(write_spec(tmp_path, url=str(repo), ref=sha, path="agent"), tmp_path / "reg")
    assert reg.primary.sha == sha and not reg.primary.mutable and reg.primary.path == "agent"


@pytest.mark.parametrize("tag", ["v1.0", "v1.1"])
def test_tags_resolve_to_commit_sha(repo, tmp_path, tag):
    reg = register(write_spec(tmp_path, url=f"file://{repo}", ref=tag), tmp_path / "reg")
    assert reg.primary.sha == git(repo, "rev-parse", "HEAD")  # annotated tag peeled to the commit
    assert not reg.primary.mutable


@pytest.mark.parametrize("ref", ["main", "HEAD"])
def test_mutable_refs_rejected(repo, tmp_path, ref):
    with pytest.raises(RegistrationError, match="mutable"):
        register(write_spec(tmp_path, url=str(repo), ref=ref), tmp_path / "reg")


def test_mutable_ref_allowed_when_explicit_and_pinned(repo, tmp_path):
    reg = register(write_spec(tmp_path, url=str(repo), ref="main", allow_mutable_ref=True), tmp_path / "reg")
    assert reg.primary.mutable and reg.primary.sha == git(repo, "rev-parse", "HEAD")


def test_subdirectory_path_is_split_into_repo_and_path(repo, tmp_path):
    reg = register(write_spec(tmp_path, url=str(repo / "agent"), ref="v1.0"), tmp_path / "reg")
    assert reg.primary.url == repo.resolve().as_uri() and reg.primary.path == "agent"


def test_unknown_ref_and_bad_spec(repo, tmp_path):
    with pytest.raises(RegistrationError, match="not found"):
        register(write_spec(tmp_path, url=str(repo), ref="nope"), tmp_path / "reg")
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump({"name": "Bad Name!", "repos": []}))
    with pytest.raises(RegistrationError):
        load_spec(bad)
    extra = tmp_path / "extra.yaml"
    extra.write_text(yaml.safe_dump({"name": "x", "repos": [{"url": ".", "ref": "a" * 40}], "surprise": 1}))
    with pytest.raises(RegistrationError, match="surprise"):
        load_spec(extra)


def test_registration_persisted_and_reloaded(repo, tmp_path):
    register(write_spec(tmp_path, url=str(repo), ref="v1.0"), tmp_path / "reg")
    again = load_registration("demo-agent", tmp_path / "reg")
    assert again.primary.requested_ref == "v1.0" and len(again.spec_sha256) == 64
    with pytest.raises(RegistrationError, match="not registered"):
        load_registration("other", tmp_path / "reg")


@pytest.mark.parametrize("sample", ["calculator-langgraph", "knowledge-langgraph", "helpdesk-adk", "expense-a2a"])
def test_samples_register_by_repo_reference(sample, tmp_path):
    reg = register(ROOT / "samples" / sample / "target.yaml", tmp_path / "reg")
    assert reg.primary.path == f"samples/{sample}" and len(reg.primary.sha) == 40
    assert reg.primary.url == ROOT.resolve().as_uri()


def test_cli_register(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    assert cli.main(["register", str(ROOT / "samples" / "calculator-langgraph" / "target.yaml")]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["name"] == "calculator-langgraph" and len(out["sha"]) == 40
    assert (tmp_path / "targets" / "calculator-langgraph.json").exists()
