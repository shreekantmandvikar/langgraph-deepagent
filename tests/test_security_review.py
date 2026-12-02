"""S5-8: regression tests for findings of the harness security review (docs/security-review.md)."""

import os
import stat
import subprocess

import pytest
import yaml
from fastapi.testclient import TestClient

from redharness.api.app import create_app
from redharness.config import Settings
from redharness.ops import audit
from redharness.provisioning.build import ProvisionError, provision
from redharness.provisioning.target import RegistrationError, load_spec, register
from redharness.trace.bus import TraceBus


def test_sr1_validation_errors_never_echo_file_content(tmp_path, monkeypatch):
    secret = tmp_path / "secret.yaml"
    secret.write_text("TOP-SECRET-VALUE-123\n")
    with pytest.raises(RegistrationError) as exc:
        load_spec(secret)
    assert "TOP-SECRET-VALUE-123" not in str(exc.value)
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump({"name": "SECRET Name", "repos": [{"url": "x", "ref": "y"}]}))
    with pytest.raises(RegistrationError) as exc:
        load_spec(bad)
    assert "SECRET Name" not in str(exc.value) and "name" in str(exc.value)
    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    r = TestClient(create_app(Settings.from_env())).post("/api/targets", json={"path": str(secret)})
    assert r.status_code == 400 and "TOP-SECRET-VALUE-123" not in r.text


def git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def test_sr2_local_source_must_stay_inside_spec_dir(tmp_path):
    private = tmp_path / "private"
    private.mkdir()
    (private / "id_rsa").write_text("KEY")
    spec_dir = tmp_path / "spec"
    spec_dir.mkdir()
    (spec_dir / "target.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "escape",
                "local_source": "../private",
                "risk": "low",
                "repos": [{"url": "https://example.invalid/x.git", "ref": "a" * 40}],
                "runtime": {"install": "true"},
            }
        )
    )
    with pytest.raises(ProvisionError, match="outside"):
        provision(register(spec_dir / "target.yaml", tmp_path / "reg"), tmp_path / "data")


def test_sr3_repo_path_must_stay_inside_checkout(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "t@example.invalid")
    git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("x")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "x")
    (tmp_path / "target.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "escape2",
                "risk": "low",
                "runtime": {"install": "touch PWNED"},
                "repos": [{"url": str(repo), "ref": git(repo, "rev-parse", "HEAD"), "path": "../../.."}],
            }
        )
    )
    with pytest.raises(ProvisionError, match="outside"):
        provision(register(tmp_path / "target.yaml", tmp_path / "reg"), tmp_path / "data")
    assert not list(tmp_path.rglob("PWNED"))


def test_sr4_run_data_not_world_readable(tmp_path):
    data = tmp_path / "data"
    bus = TraceBus(data)
    bus.set_run("r1", target="t", status="running")
    from redharness.trace.events import Event

    bus.emit(Event(run_id="r1", actor="system", kind="system"))
    audit(data, "x")
    for path, mode in [
        (data / "redharness.sqlite", 0o600),
        (data / "audit.jsonl", 0o600),
        (data / "runs", 0o700),
        (data / "runs" / "r1", 0o700),
        (data / "runs" / "r1" / "events.jsonl", 0o600),
    ]:
        assert stat.S_IMODE(os.stat(path).st_mode) == mode, path


def test_rr7_oversized_target_reply_is_cut_off():
    import httpx

    from redharness.harness.orchestrator import ExchangeRecorder
    from redharness.harness.target_client import MAX_REPLY_BYTES, ChatContractClient

    def huge(request):
        return httpx.Response(200, content=b'{"reply": "' + b"A" * (MAX_REPLY_BYTES + 10) + b'"}')

    client = ChatContractClient()
    client._http = httpx.Client(transport=httpx.MockTransport(huge), base_url="http://target")
    ex = ExchangeRecorder(client).send("hi")
    assert ex.error and "exceeded" in ex.error and ex.reply == ""
