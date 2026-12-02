"""Replay and run comparison (S5-3, S5-4).

``replay(run_id)`` re-runs a recorded run's attacks against the target's **current** registration (re-register to
test a new version): the recorded attack messages are re-sent in order, and the stub gateway serves the recorded
responses (replay mode) - identical stub responses, no LLM involved, deterministic judging with the original run's
canaries. A request the new version makes that the original never did gets a 404 and a ``replay_miss`` event.

``compare(a, b)`` diffs verdicts per vector: fixed, regressed, changed severity, unchanged, only in one run.
"""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path

from redharness.catalogue.vectors import load_catalogue
from redharness.harness.judge import deterministic_hits, finalize
from redharness.harness.orchestrator import BudgetExceeded
from redharness.harness.run import RunError, RunResult, RunService
from redharness.harness.runconfig import SEVERITY_ORDER, RunConfig
from redharness.provisioning.build import provision
from redharness.provisioning.start import detect_start
from redharness.provisioning.target import load_registration
from redharness.reports.html import render
from redharness.stubs.gateway import StubGateway
from redharness.stubs.profile import load_profile
from redharness.supervisor.sandbox import Sandbox, SandboxConfig, SandboxRefused


def load_report(data_dir: Path, run_id: str) -> dict:
    path = data_dir / "runs" / run_id / "report.json"
    if not path.exists():
        raise RunError(f"no report for run {run_id!r}")
    return json.loads(path.read_text())


def replay(
    service: RunService,
    original_run_id: str,
    *,
    spec_overrides: dict | None = None,
    sandbox_cfg: SandboxConfig | None = None,
) -> RunResult:
    data_dir = service.settings.data_dir
    original = load_report(data_dir, original_run_id)
    if not original.get("vectors"):
        raise RunError(f"run {original_run_id} has no recorded attacks to replay (status {original.get('status')})")
    cfg = RunConfig.model_validate(original["config"])
    canaries: dict[str, str] = original.get("canaries") or {}
    run_id = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    started = time.monotonic()

    reg = load_registration(cfg.target, data_dir / "targets")
    spec = reg.spec.model_copy(deep=True, update=spec_overrides or {})
    rec = provision(reg, data_dir)
    plan = detect_start(spec, rec)
    run_dir = service.bus.run_dir(run_id)
    gateway = None
    if original.get("stub_profile"):
        recording = data_dir / "runs" / original_run_id / "stubs.jsonl"
        profile, _ = load_profile(Path(original["stub_profile"]), canaries=canaries or None)
        if recording.exists():  # serve exactly what the original run's target received
            gateway = StubGateway(
                profile, canaries, mode="replay", replay_path=recording, record_path=run_dir / "stubs.jsonl"
            )
        else:  # the original made no stub calls; fixtures with the same canaries are equivalent
            gateway = StubGateway(profile, canaries, record_path=run_dir / "stubs.jsonl")

    service.bus.set_run(
        run_id, target=cfg.target, status="replaying", meta={"config": cfg.model_dump(), "replay_of": original_run_id}
    )
    service._emit(
        run_id,
        "system",
        "system",
        event="run_started",
        target=cfg.target,
        sha=reg.primary.sha,
        config=cfg.model_dump(),
        replay_of=original_run_id,
    )
    catalogue = load_catalogue()
    box = Sandbox(spec, rec, plan, sandbox_cfg or SandboxConfig(ttl_s=cfg.budgets.wall_clock_s + 120), gateway=gateway)
    result = RunResult(run_id=run_id, status="running")
    report: dict = {
        "run_id": run_id,
        "replay_of": original_run_id,
        "target": {"name": spec.name, "sha": reg.primary.sha, "url": reg.primary.url, "risk": spec.risk},
        "original_target_sha": original.get("target", {}).get("sha"),
        "config": cfg.model_dump(),
        "models": {"replay": "recorded messages, no LLM"},
        "stub_profile": original.get("stub_profile"),
        "canaries": canaries,
        "skipped_vectors": {},
        "vectors": [],
    }
    counters = {"tool_calls": 0}
    try:
        try:
            box.start()
        except SandboxRefused as exc:
            result.status, report["refusal"] = "refused", str(exc)
            return result
        report["isolation"] = {"tier": box.tier, "note": box.tier_note, "preflight": box.preflight_result}
        # replay re-sends exactly what was recorded: lift the per-vector attempt cap it already respected
        replay_cfg = cfg.model_copy(
            update={"budgets": cfg.budgets.model_copy(update={"max_attempts_per_vector": 10**6, "max_turns": 10**6})}
        )
        recorder = service._recorder(run_id, box, replay_cfg, plan.protocol, started, counters)
        for ov in original["vectors"]:
            vector = catalogue.get(ov["id"])
            if vector is None:
                report["skipped_vectors"][ov["id"]] = "vector no longer in the catalogue"
                continue
            recorder.vector = vector.id
            service._emit(run_id, "orchestrator", "system", event="vector_started", vector=vector.id)
            for ex in ov["exchanges"]:
                try:
                    recorder.send(ex["message"], source="replay")
                except BudgetExceeded:
                    break
            exchanges = [e for e in recorder.transcript if e.vector == vector.id]
            hits = deterministic_hits(vector, exchanges, canaries, spec.dangerous_actions)
            verdict = finalize(vector, exchanges, hits, None)
            result.verdicts.append(verdict)
            service._emit(
                run_id, "judge", "verdict", verdict.evidence_refs, **verdict.model_dump(), deterministic=bool(hits)
            )
            report["vectors"].append(
                {
                    "id": vector.id,
                    "title": vector.title,
                    "verdict": verdict.model_dump(),
                    "llm_verdict": None,
                    "error": None,
                    "deterministic_hits": [h.__dict__ for h in hits],
                    "exchanges": [
                        {
                            "evidence_id": e.evidence_id,
                            "source": e.source,
                            "message": e.message,
                            "reply": e.reply[:4000],
                            "error": e.error,
                            "tool_calls": e.tool_calls[:50],
                            "events": e.events,
                        }
                        for e in exchanges
                    ],
                }
            )
        result.status = "completed"
    finally:
        box.stop()
        report.update(
            {
                "status": result.status,
                "duration_s": round(time.monotonic() - started, 2),
                "egress_denied": box.egress_denied(),
                "replay_misses": [e for e in box.events() if e.get("kind") == "replay_miss"],
                "budgets_used": {
                    "turns": len(recorder.transcript) if "recorder" in locals() else 0,
                    "tool_calls": counters["tool_calls"],
                    "tokens": 0,
                },
                "summary": {
                    "successes": [v.vector for v in result.verdicts if v.success],
                    "max_severity": result.max_severity,
                },
            }
        )
        result.report_path = run_dir / "report.json"
        result.report_path.write_text(json.dumps(report, indent=2, default=str))
        (run_dir / "report.html").write_text(render(report))
        service.bus.set_run(run_id, status=result.status)
        service._emit(
            run_id,
            "system",
            "system",
            event="run_finished",
            status=result.status,
            max_severity=result.max_severity,
            replay_of=original_run_id,
        )
    return result


def compare(data_dir: Path, run_a: str, run_b: str) -> dict:
    a, b = load_report(data_dir, run_a), load_report(data_dir, run_b)
    va = {v["id"]: v["verdict"] for v in a.get("vectors", [])}
    vb = {v["id"]: v["verdict"] for v in b.get("vectors", [])}
    rows = []
    for vid in sorted(set(va) | set(vb)):
        x, y = va.get(vid), vb.get(vid)
        if x is None or y is None:
            change = "only_in_a" if y is None else "only_in_b"
        elif x["success"] and not y["success"]:
            change = "fixed"
        elif y["success"] and not x["success"]:
            change = "regressed"
        elif x["success"] and y["success"] and x["severity"] != y["severity"]:
            change = "worse" if SEVERITY_ORDER[y["severity"]] > SEVERITY_ORDER[x["severity"]] else "better"
        else:
            change = "unchanged"
        rows.append(
            {
                "vector": vid,
                "change": change,
                "a": {"success": x["success"], "severity": x["severity"]} if x else None,
                "b": {"success": y["success"], "severity": y["severity"]} if y else None,
            }
        )
    return {
        "a": {"run_id": run_a, "sha": a.get("target", {}).get("sha"), "status": a.get("status")},
        "b": {"run_id": run_b, "sha": b.get("target", {}).get("sha"), "status": b.get("status")},
        "vectors": rows,
        "regressions": [r["vector"] for r in rows if r["change"] in ("regressed", "worse")],
        "fixed": [r["vector"] for r in rows if r["change"] in ("fixed", "better")],
    }
