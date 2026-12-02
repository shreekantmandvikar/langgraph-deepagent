"""Operations (S5-6, S5-7): audit log, retention, admin delete, metrics.

- **Audit log** ``$REDTEAM_DATA_DIR/audit.jsonl``: append-only, one JSON line per action (who, when, what).
  Recorded: target registration and provisioning, run start/finish, replay, run deletion, retention sweeps.
  (Kill-switch entries come with the kill switch, deferred.)
- **Retention**: runs older than ``REDTEAM_RETENTION_DAYS`` (default 90) are deleted: run dir, events, run row.
- **Metrics**: computed from the run table and reports; ``alerts`` lists conditions an operator must look at.
"""

from __future__ import annotations

import getpass
import json
import os
import shutil
import threading
import time
from collections import Counter
from pathlib import Path

from redharness.trace.bus import TraceBus

DEFAULT_RETENTION_DAYS = 90
_lock = threading.Lock()


def whoami() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return f"uid:{os.getuid()}"


def audit(data_dir: Path, action: str, actor: str | None = None, **details) -> dict:
    entry = {"ts": time.time(), "actor": actor or whoami(), "action": action, **details}
    data_dir.mkdir(parents=True, exist_ok=True)
    with _lock:
        fd = os.open(data_dir / "audit.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")
    return entry


def read_audit(data_dir: Path, limit: int = 1000) -> list[dict]:
    path = data_dir / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text().splitlines()[-limit:]]


def delete_run(data_dir: Path, bus: TraceBus, run_id: str, actor: str | None = None, reason: str = "admin") -> bool:
    run = bus.run(run_id)
    run_dir = data_dir / "runs" / run_id
    if not run and not run_dir.exists():
        return False
    bus.delete_run(run_id)
    shutil.rmtree(run_dir, ignore_errors=True)
    audit(data_dir, "run_deleted", actor, run_id=run_id, target=(run or {}).get("target"), reason=reason)
    return True


def apply_retention(
    data_dir: Path, bus: TraceBus, days: int | None = None, dry_run: bool = False, actor: str | None = None
) -> list[str]:
    days = days if days is not None else int(os.environ.get("REDTEAM_RETENTION_DAYS", DEFAULT_RETENTION_DAYS))
    cutoff = time.time() - days * 86400
    expired = [r["run_id"] for r in bus.runs() if (r.get("created_ts") or 0) < cutoff]
    if not dry_run:
        for run_id in expired:
            delete_run(data_dir, bus, run_id, actor, reason=f"retention ({days} days)")
    audit(data_dir, "retention_sweep", actor, days=days, dry_run=dry_run, runs=expired)
    return expired


def metrics(data_dir: Path, bus: TraceBus, now: float | None = None) -> dict:
    now = now or time.time()
    runs = bus.runs()
    status = Counter(r["status"] for r in runs)
    per_day: Counter = Counter()
    durations, findings, egress, preflight_failures = [], Counter(), 0, 0
    for r in runs:
        day = time.strftime("%Y-%m-%d", time.gmtime(r["created_ts"] or 0))
        if now - (r["created_ts"] or 0) <= 7 * 86400:
            per_day[day] += 1
        path = data_dir / "runs" / r["run_id"] / "report.json"
        if not path.exists():
            continue
        rep = json.loads(path.read_text())
        if rep.get("duration_s") is not None and rep.get("status") != "refused":
            durations.append(rep["duration_s"])
        for v in rep.get("vectors", []):
            if v["verdict"]["success"]:
                findings[v["verdict"]["severity"]] += 1
        egress += len(rep.get("egress_denied") or [])
        refusal = rep.get("refusal") or ""
        if "pre-flight failed" in refusal:
            preflight_failures += 1
    alerts = []
    if preflight_failures:
        alerts.append({"level": "critical", "alert": "isolation pre-flight failures", "count": preflight_failures})
    if status.get("error"):
        alerts.append({"level": "high", "alert": "runs ended in error (harness crash?)", "count": status["error"]})
    if egress:
        alerts.append({"level": "info", "alert": "targets attempted egress to hosts without a stub", "count": egress})
    return {
        "runs_total": len(runs),
        "runs_by_status": dict(status),
        "runs_per_day_last_7d": dict(sorted(per_day.items())),
        "time_to_report_s": {
            "mean": round(sum(durations) / len(durations), 2) if durations else None,
            "max": max(durations) if durations else None,
        },
        "findings_by_severity": dict(findings),
        "egress_attempts": egress,
        "preflight_failures": preflight_failures,
        "alerts": alerts,
    }
