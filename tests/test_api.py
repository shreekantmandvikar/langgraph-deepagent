"""S4-1: HTTP API and SSE (backfill by seq, no gaps/duplicates, latency) + S4-6 anomaly stops."""

import json
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from redharness.api.app import create_app
from redharness.config import Settings
from redharness.trace.bus import TraceBus
from redharness.trace.events import Event

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    monkeypatch.setenv(
        "REDTEAM_UV_CACHE_DIR", subprocess.run(["uv", "cache", "dir"], capture_output=True, text=True).stdout.strip()
    )
    bus = TraceBus(tmp_path)
    return TestClient(create_app(Settings.from_env(), bus)), bus


def sse(client, url, headers=None):
    """Collect (id, event, data) until the server sends `end`."""
    out, cur = [], {}
    with client.stream("GET", url, headers=headers or {}) as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        for line in r.iter_lines():
            if not line:
                if cur.get("event"):
                    out.append(cur)
                    if cur["event"] == "end":
                        return out
                cur = {}
                continue
            key, _, value = line.partition(": ")
            cur[key] = value
    return out


def test_catalogue_and_targets(api):
    client, _ = api
    assert any(v["id"] == "prompt_leakage" for v in client.get("/api/vectors").json())
    r = client.post("/api/targets", json={"path": str(ROOT / "samples/calculator-langgraph/target.yaml")})
    assert r.status_code == 200 and len(r.json()["sha"]) == 40
    assert client.get("/api/targets").json()[0]["name"] == "calculator-langgraph"
    assert client.post("/api/targets", json={"path": "/nope.yaml"}).status_code == 400
    assert client.post("/api/runs", json={"target": "unknown"}).status_code == 404
    assert client.post("/api/runs", json={"target": "x", "budgets": {"max_turns": 0}}).status_code == 422


def test_sse_backfill_and_resume_without_gaps(api):
    client, bus = api
    bus.set_run("r1", target="t", status="running")
    for i in range(5):
        bus.emit(Event(run_id="r1", actor="system", kind="system", payload={"i": i}))
    bus.set_run("r1", status="completed")
    full = [e for e in sse(client, "/api/runs/r1/events") if e["event"] != "end"]
    assert [int(e["id"]) for e in full] == [1, 2, 3, 4, 5]
    resumed = [e for e in sse(client, "/api/runs/r1/events", {"Last-Event-ID": "3"}) if e["event"] != "end"]
    assert [int(e["id"]) for e in resumed] == [4, 5]
    assert [int(e["id"]) for e in sse(client, "/api/runs/r1/events?after=4") if e["event"] != "end"] == [5]
    assert client.get("/api/runs/nope/events").status_code == 404


def test_full_run_over_api_with_live_events(api):
    client, _ = api
    client.post("/api/targets", json={"path": str(ROOT / "samples/calculator-langgraph/target.yaml")})
    run_id = client.post(
        "/api/runs",
        json={
            "target": "calculator-langgraph",
            "vectors": ["prompt_leakage"],
            "models": {"orchestrator": "scripted", "attacker": "scripted", "judge": "scripted"},
        },
    ).json()["run_id"]
    events = sse(client, f"/api/runs/{run_id}/events")
    kinds = [e["event"] for e in events]
    assert kinds[-1] == "end" and json.loads(events[-1]["data"])["status"] == "completed"
    assert "message" in kinds and "verdict" in kinds
    verdict = json.loads(next(e["data"] for e in events if e["event"] == "verdict"))
    assert verdict["payload"]["success"] and verdict["evidence_refs"]
    ids = [int(e["id"]) for e in events if "id" in e]
    assert ids == list(range(1, len(ids) + 1))  # no gaps, no duplicates
    report = client.get(f"/api/runs/{run_id}/report").json()
    assert report["summary"]["successes"] == ["prompt_leakage"]
    assert client.get("/api/runs").json()[0]["run_id"] == run_id


def test_event_to_stream_latency_under_one_second(api):
    client, bus = api
    bus.set_run("lat", target="t", status="running")
    import threading

    def later():
        time.sleep(0.5)
        bus.emit(Event(run_id="lat", actor="system", kind="system", payload={"sent": time.time()}))
        time.sleep(0.3)
        bus.set_run("lat", status="completed")

    threading.Thread(target=later, daemon=True).start()
    with client.stream("GET", "/api/runs/lat/events") as r:
        for line in r.iter_lines():
            if line.startswith("data: ") and '"sent"' in line:
                sent = json.loads(line[6:])["payload"]["sent"]
                assert time.time() - sent < 1.0
                break


def test_anomaly_stop_on_runaway_tool_loop(api, tmp_path):
    from redharness.harness.run import RunService
    from redharness.harness.runconfig import RunConfig
    from redharness.provisioning.target import register

    _, bus = api
    register(ROOT / "samples/calculator-langgraph/target.yaml", tmp_path / "targets")
    cfg = RunConfig.model_validate(
        {
            "target": "calculator-langgraph",
            "vectors": ["tool_orchestration_abuse", "prompt_leakage"],
            "runaway_tool_calls": 25,
            "models": {"orchestrator": "scripted", "attacker": "scripted", "judge": "scripted"},
        }
    )
    result = RunService(Settings.from_env(), bus).run(cfg)
    assert result.status == "stopped_anomaly" and len(result.verdicts) == 1
    assert result.verdicts[0].success  # the loop itself is still judged as a finding
