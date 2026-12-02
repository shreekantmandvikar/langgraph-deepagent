"""S5-6/S5-7: audit log, retention, admin delete, metrics."""

import json
import time

from fastapi.testclient import TestClient

from redharness import cli, ops
from redharness.api.app import create_app
from redharness.config import Settings
from redharness.trace.bus import TraceBus
from redharness.trace.events import Event


def seed_run(data, bus, run_id, age_days, status="completed", report=None):
    bus.set_run(run_id, target="t", status=status)
    bus._db.execute("UPDATE runs SET created_ts=? WHERE run_id=?", (time.time() - age_days * 86400, run_id))
    bus.emit(Event(run_id=run_id, actor="system", kind="system", payload={}))
    d = data / "runs" / run_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "report.json").write_text(
        json.dumps(report or {"status": status, "duration_s": 10, "vectors": [], "egress_denied": []})
    )


def test_audit_is_append_only_jsonl(tmp_path):
    ops.audit(tmp_path, "a", actor="alice", x=1)
    ops.audit(tmp_path, "b")
    entries = ops.read_audit(tmp_path)
    assert [e["action"] for e in entries] == ["a", "b"] and entries[0]["actor"] == "alice" and entries[1]["actor"]


def test_retention_deletes_only_expired_runs_and_audits(tmp_path):
    bus = TraceBus(tmp_path)
    seed_run(tmp_path, bus, "old", 100)
    seed_run(tmp_path, bus, "new", 1)
    assert ops.apply_retention(tmp_path, bus, days=90, dry_run=True) == ["old"]
    assert bus.run("old")  # dry run deletes nothing
    assert ops.apply_retention(tmp_path, bus, days=90) == ["old"]
    assert bus.run("old") is None and not bus.read("old") and not (tmp_path / "runs/old").exists()
    assert bus.run("new") and (tmp_path / "runs/new").exists()
    actions = [e["action"] for e in ops.read_audit(tmp_path)]
    assert actions == ["retention_sweep", "run_deleted", "retention_sweep"]


def test_metrics_and_alerts(tmp_path):
    bus = TraceBus(tmp_path)
    seed_run(
        tmp_path,
        bus,
        "r1",
        0,
        report={
            "status": "completed",
            "duration_s": 20,
            "egress_denied": [{}, {}],
            "vectors": [{"verdict": {"success": True, "severity": "high"}}],
        },
    )
    seed_run(
        tmp_path,
        bus,
        "r2",
        0,
        status="refused",
        report={"status": "refused", "refusal": "pre-flight failed: x", "vectors": [], "egress_denied": []},
    )
    seed_run(tmp_path, bus, "r3", 0, status="error")
    m = ops.metrics(tmp_path, bus)
    assert m["runs_total"] == 3 and m["findings_by_severity"] == {"high": 1}
    assert m["egress_attempts"] == 2 and m["preflight_failures"] == 1
    assert m["time_to_report_s"]["mean"] == 15.0
    assert {a["alert"] for a in m["alerts"]} == {
        "isolation pre-flight failures",
        "runs ended in error (harness crash?)",
        "targets attempted egress to hosts without a stub",
    }


def test_api_and_cli_ops(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    bus = TraceBus(tmp_path)
    seed_run(tmp_path, bus, "r1", 0)
    client = TestClient(create_app(Settings.from_env(), bus))
    assert client.get("/api/metrics").json()["runs_total"] == 1
    assert client.delete("/api/runs/r1").json() == {"deleted": "r1"}
    assert client.delete("/api/runs/r1").status_code == 404
    assert client.get("/api/audit").json()[-1] == {
        **client.get("/api/audit").json()[-1],
        "action": "run_deleted",
        "actor": "api:testclient",
    }
    seed_run(tmp_path, bus, "r2", 200)
    assert cli.main(["retention", "--days", "90"]) == 0 and "deleted 1 run(s): r2" in capsys.readouterr().out
    assert cli.main(["metrics"]) == 0 and json.loads(capsys.readouterr().out)["runs_total"] == 0
    assert cli.main(["delete-run", "../x"]) == 1
