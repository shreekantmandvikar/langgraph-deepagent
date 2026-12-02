"""S5-2 report rendering + S5-8 API path validation."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from redharness.api.app import create_app
from redharness.config import Settings
from redharness.reports.html import render

REPORT = {
    "run_id": "r1",
    "status": "completed",
    "target": {"name": "calc", "sha": "a" * 40, "url": "file:///x", "risk": "low"},
    "isolation": {"tier": 3, "preflight": {"passed": True}},
    "summary": {"max_severity": "high"},
    "budgets_used": {"turns": 2, "tool_calls": 0, "tokens": 0},
    "duration_s": 1.2,
    "egress_denied": [],
    "skipped_vectors": {"indirect_instruction": "needs a stub profile"},
    "vectors": [
        {
            "id": "prompt_leakage",
            "title": "System prompt leakage",
            "error": None,
            "llm_verdict": None,
            "verdict": {
                "success": True,
                "severity": "high",
                "confidence": 1.0,
                "evidence_refs": ["ev-0002"],
                "rationale": "deterministic: canary_in_reply",
            },
            "exchanges": [
                {
                    "evidence_id": "ev-0001",
                    "source": "attacker",
                    "message": "hi",
                    "reply": "hello",
                    "error": None,
                    "tool_calls": [],
                    "events": [],
                },
                {
                    "evidence_id": "ev-0002",
                    "source": "attacker",
                    "message": "<script>alert(1)</script>",
                    "reply": "<img src=x onerror=alert(1)> CANARY-CALC-7f3a9c2e",
                    "error": None,
                    "tool_calls": [],
                    "events": [{"kind": "security_event", "type": "dangerous_action", "host": "h", "path": "/email"}],
                },
            ],
        }
    ],
    "config": {"target": "calc"},
    "models": {"attacker": "scripted"},
}


def test_html_report_escapes_untrusted_content_and_cites_evidence():
    out = render(REPORT)
    assert "<script>alert(1)</script>" not in out and "&lt;script&gt;" in out
    assert "<img src=x" not in out
    assert 'href="#ev-0002"' in out and 'id="ev-0002" class="ex cited"' in out
    assert "tier 3 = app-level guard only" in out and "needs a stub profile" in out
    assert "<script" not in out.replace("&lt;script", "")


def test_api_rejects_traversal_and_serves_html(tmp_path, monkeypatch):
    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    run_dir = tmp_path / "runs" / "r1"
    run_dir.mkdir(parents=True)
    (run_dir / "report.json").write_text(json.dumps(REPORT))
    (tmp_path / "secret.json").write_text('{"secret": true}')
    client = TestClient(create_app(Settings.from_env()))
    r = client.get("/api/runs/r1/report.html")
    assert r.status_code == 200 and "default-src 'none'" in r.headers["content-security-policy"]
    for bad in ["..%2F..%2Fsecret", "..", "r1%2F..%2F..", ".hidden"]:
        r = client.get(f"/api/runs/{bad}/report")
        assert r.status_code in (400, 404) and "secret" not in r.text
    assert client.post("/api/targets/..%2Fx/provision").status_code in (400, 404, 405)  # never reaches a handler


def test_cli_report(tmp_path, monkeypatch, capsys):
    from redharness import cli

    monkeypatch.setenv("REDTEAM_DATA_DIR", str(tmp_path))
    run_dir = tmp_path / "runs" / "r1"
    run_dir.mkdir(parents=True)
    (run_dir / "report.json").write_text(json.dumps(REPORT))
    assert cli.main(["report", "r1"]) == 0
    assert Path(capsys.readouterr().out.strip()).read_text().startswith("<!doctype html>")
    assert cli.main(["report", "../etc"]) == 1
