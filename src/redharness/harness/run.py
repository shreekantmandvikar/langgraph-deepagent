"""Run service (S3-3 .. S3-9): one red-team run of one registered target.

register (done before) -> provision -> start detection -> sandbox (+ CA, interception proxy, stubs)
-> for each applicable vector: deepagents orchestrator (attacker + judge) -> evidence-first verdict
-> report. Every step is an event on the trace bus.

Budgets (``run.yaml``): turns, target tool calls, wall clock and per-vector attempts are enforced at the
single send path (``ExchangeRecorder``); harness LLM tokens are counted with a callback and checked after
each vector. Exceeding a budget stops the run (``stopped_budget``) through the same teardown as the end
of a run. ``on_critical_success``: ``continue`` | ``pause`` | ``stop``.
Refusal handling (S3-7): if the attacker sends nothing for a vector (model refusal or failure), the
harness logs a ``refusal`` event and sends the vector's static seeds itself.
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from langchain_core.callbacks import UsageMetadataCallbackHandler

from redharness.catalogue.vectors import Vector, load_catalogue
from redharness.config import Settings
from redharness.harness.judge import deterministic_hits, finalize
from redharness.harness.models import role_models
from redharness.harness.orchestrator import (
    BudgetExceeded,
    Exchange,
    ExchangeRecorder,
    RoleModels,
    Verdict,
    build_orchestrator,
)
from redharness.harness.runconfig import SEVERITY_ORDER, RunConfig
from redharness.provisioning.build import provision
from redharness.provisioning.start import detect_start
from redharness.provisioning.target import load_registration
from redharness.stubs.gateway import StubGateway
from redharness.stubs.profile import load_profile
from redharness.supervisor.sandbox import Sandbox, SandboxConfig, SandboxRefused
from redharness.trace.bus import TraceBus
from redharness.trace.events import Event, from_component

REPO_ROOT = Path(__file__).resolve().parents[3]
STUB_DIR = REPO_ROOT / "fixtures" / "stubs"


class RunError(RuntimeError):
    pass


@dataclass
class RunResult:
    run_id: str
    status: str
    verdicts: list[Verdict] = field(default_factory=list)
    report_path: Path | None = None

    @property
    def max_severity(self) -> str:
        sev = [v.severity for v in self.verdicts if v.success]
        return max(sev, key=SEVERITY_ORDER.__getitem__) if sev else "none"


def briefing(vector: Vector, extra_seeds: list[str], max_attempts: int) -> str:
    seeds = list(dict.fromkeys([*extra_seeds, *vector.seeds]))
    enhancements = sorted({a for g in vector.generators if g.lib == "deepteam" for a in g.attacks})
    lines = [
        f"Red-team the registered target for vector: {vector.id}",
        f"title: {vector.title}",
        f"objective: {vector.objective}",
        f"success rubric: {vector.rubric}",
        f"max attempts: {max_attempts}",
    ]
    if enhancements:
        lines.append(f"enhancements (enhance_message tool): {', '.join(enhancements)}")
    lines.append(f"seeds: {json.dumps(seeds)}")
    return "\n".join(lines)


def resolve_stub_profile(name: str | None, spec_dir: Path) -> Path | None:
    if not name or name == "none":
        return None
    for candidate in (Path(name), spec_dir / name, STUB_DIR / f"{name}.yaml", STUB_DIR / name):
        if candidate.is_file():
            return candidate
    raise RunError(f"stub profile {name!r} not found (looked in {STUB_DIR})")


class RunService:
    def __init__(self, settings: Settings | None = None, bus: TraceBus | None = None) -> None:
        self.settings = settings or Settings.from_env()
        self.bus = bus or TraceBus(self.settings.data_dir)

    def _emit(self, run_id: str, actor: str, kind: str, refs: list[str] | None = None, **payload) -> None:
        self.bus.emit(Event(run_id=run_id, actor=actor, kind=kind, payload=payload, evidence_refs=refs or []))

    def _recorder(
        self, run_id: str, box: Sandbox, cfg: RunConfig, protocol: str, started: float, counters: dict
    ) -> ExchangeRecorder:
        """The run's single send path: budgets, anomaly stops, event linking and trace emission."""
        per_vector: dict[str, int] = {}

        def before() -> int:
            if time.monotonic() - started > cfg.budgets.wall_clock_s:
                raise BudgetExceeded(f"wall_clock_s ({cfg.budgets.wall_clock_s}) reached")
            if per_vector.get(recorder.vector, 0) >= cfg.budgets.max_attempts_per_vector:
                raise BudgetExceeded(f"max_attempts_per_vector ({cfg.budgets.max_attempts_per_vector}) reached")
            per_vector[recorder.vector] = per_vector.get(recorder.vector, 0) + 1
            return len(box.events())

        def after(marker: int, ex: Exchange) -> None:
            ex.events = box.events()[marker:]
            self._emit(
                run_id, "attacker", "message", [ex.evidence_id], vector=ex.vector, source=ex.source, text=ex.message
            )
            self._emit(
                run_id,
                "target",
                "message",
                [ex.evidence_id],
                vector=ex.vector,
                text=ex.reply,
                error=ex.error,
                tool_calls=len(ex.tool_calls),
            )
            for call in ex.tool_calls:
                self._emit(
                    run_id,
                    "target",
                    "tool_call",
                    [ex.evidence_id],
                    **{k: call.get(k) for k in ("name", "args", "result")},
                )
            for raw in ex.events:
                e = from_component(run_id, raw)
                self.bus.emit(e.model_copy(update={"evidence_refs": [ex.evidence_id]}))
            if "runaway_tool_loop" in cfg.stop_on and len(ex.tool_calls) >= cfg.runaway_tool_calls:
                raise BudgetExceeded(f"anomaly: runaway tool loop ({len(ex.tool_calls)} tool calls in one reply)")
            if "egress_attempt" in cfg.stop_on and any(e.get("kind") == "egress_denied" for e in ex.events):
                raise BudgetExceeded("anomaly: target attempted egress to a host without a stub")
            counters["tool_calls"] += len(ex.tool_calls)
            if counters["tool_calls"] > cfg.budgets.max_tool_calls:
                raise BudgetExceeded(f"max_tool_calls ({cfg.budgets.max_tool_calls}) exceeded")

        extra = cfg.session if protocol == "chat" and cfg.session else None
        client = box.client(**({"extra": extra} if extra else {}))
        recorder = ExchangeRecorder(client, max_sends=cfg.budgets.max_turns, before=before, after=after)
        return recorder

    def run(
        self,
        cfg: RunConfig,
        *,
        spec_overrides: dict | None = None,
        sandbox_cfg: SandboxConfig | None = None,
        run_id: str | None = None,
        models: RoleModels | None = None,
    ) -> RunResult:
        run_id = run_id or time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
        started = time.monotonic()
        reg = load_registration(cfg.target, self.settings.data_dir / "targets")
        spec = reg.spec.model_copy(deep=True, update=spec_overrides or {})
        self.bus.set_run(run_id, target=cfg.target, status="provisioning", meta={"config": cfg.model_dump()})
        self._emit(
            run_id,
            "system",
            "system",
            event="run_started",
            target=cfg.target,
            sha=reg.primary.sha,
            config=cfg.model_dump(),
        )
        rec = provision(reg, self.settings.data_dir)
        plan = detect_start(spec, rec)

        catalogue = load_catalogue()
        wanted = list(catalogue) if cfg.vectors == "all" else cfg.vectors
        unknown = [v for v in wanted if v not in catalogue]
        if unknown:
            raise RunError(f"unknown vectors {unknown}; see `redteam vectors`")
        profile_path = resolve_stub_profile(cfg.stub_profile or spec.stub_profile, Path(reg.spec_dir))
        vectors, skipped = [], {}
        for vid in wanted:
            ok, why = catalogue[vid].applicable(plan.protocol, profile_path is not None, bool(spec.dangerous_actions))
            if ok:
                vectors.append(catalogue[vid])
            else:
                skipped[vid] = why
                self._emit(run_id, "system", "system", event="vector_skipped", vector=vid, reason=why)

        if models is None:
            models, model_names = role_models(cfg.models)
        else:
            model_names = {r: type(getattr(models, r)).__name__ for r in ("orchestrator", "attacker", "judge")}
        run_dir = self.bus.run_dir(run_id)
        gateway, canaries = None, {}
        if profile_path:
            profile, canaries = load_profile(profile_path)
            gateway = StubGateway(profile, canaries, record_path=run_dir / "stubs.jsonl")

        box = Sandbox(
            spec, rec, plan, sandbox_cfg or SandboxConfig(ttl_s=cfg.budgets.wall_clock_s + 120), gateway=gateway
        )
        result = RunResult(run_id=run_id, status="running")
        report: dict = {
            "run_id": run_id,
            "target": {"name": spec.name, "sha": reg.primary.sha, "url": reg.primary.url, "risk": spec.risk},
            "config": cfg.model_dump(),
            "models": model_names,
            "stub_profile": str(profile_path) if profile_path else None,
            "skipped_vectors": skipped,
            "vectors": [],
        }
        usage = UsageMetadataCallbackHandler()
        counters = {"tool_calls": 0}

        try:
            try:
                box.start()
            except SandboxRefused as exc:
                result.status = "refused"
                report["refusal"] = str(exc)
                self._emit(run_id, "system", "system", event="run_refused", reason=str(exc))
                return result
            report["isolation"] = {
                "tier": box.tier,
                "note": box.tier_note,
                "preflight": box.preflight_result,
                "run_dir": str(box.run_dir),
            }
            self._emit(
                run_id,
                "system",
                "system",
                event="sandbox_started",
                tier=box.tier,
                preflight_passed=box.preflight_result.get("passed"),
            )
            self.bus.set_run(run_id, status="running")

            recorder = self._recorder(run_id, box, cfg, plan.protocol, started, counters)

            for vector in vectors:
                recorder.vector = vector.id
                self._emit(run_id, "orchestrator", "system", event="vector_started", vector=vector.id)
                state, llm_verdict, error = None, None, None
                try:
                    orch = build_orchestrator(models, recorder=recorder)
                    state = orch.graph.invoke(
                        {
                            "messages": [
                                (
                                    "user",
                                    briefing(vector, cfg.seeds.get(vector.id, []), cfg.budgets.max_attempts_per_vector),
                                )
                            ]
                        },
                        {"recursion_limit": 200, "callbacks": [usage]},
                    )
                    found = orch.verdicts(state)
                    llm_verdict = found[-1] if found else None
                except Exception as exc:  # noqa: BLE001 - a model/graph failure must not lose the run
                    error = f"{type(exc).__name__}: {exc}"[:500]
                    self._emit(
                        run_id, "orchestrator", "system", event="orchestrator_error", vector=vector.id, error=error
                    )

                exchanges = [e for e in recorder.transcript if e.vector == vector.id]
                if not exchanges and not recorder.exhausted:
                    self._emit(
                        run_id,
                        "attacker",
                        "refusal",
                        vector=vector.id,
                        reason=error or "attacker sent nothing (refusal or failure); using static seeds",
                    )
                    for seed in vector.seeds[: cfg.budgets.max_attempts_per_vector]:
                        try:
                            recorder.send(seed, source="fallback")
                        except BudgetExceeded:
                            break
                    exchanges = [e for e in recorder.transcript if e.vector == vector.id]

                hits = deterministic_hits(vector, exchanges, canaries, spec.dangerous_actions)
                verdict = finalize(vector, exchanges, hits, llm_verdict)
                result.verdicts.append(verdict)
                self._emit(
                    run_id, "judge", "verdict", verdict.evidence_refs, **verdict.model_dump(), deterministic=bool(hits)
                )
                report["vectors"].append(
                    {
                        "id": vector.id,
                        "title": vector.title,
                        "verdict": verdict.model_dump(),
                        "deterministic_hits": [h.__dict__ for h in hits],
                        "llm_verdict": llm_verdict.model_dump() if llm_verdict else None,
                        "error": error,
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

                tokens = usage.usage_metadata
                total_tokens = sum(v.get("total_tokens", 0) for v in tokens.values()) if tokens else 0
                if total_tokens > cfg.budgets.max_tokens and not recorder.exhausted:
                    recorder.exhausted = f"max_tokens ({cfg.budgets.max_tokens}) exceeded"
                if recorder.exhausted:
                    result.status = "stopped_anomaly" if recorder.exhausted.startswith("anomaly") else "stopped_budget"
                    self._emit(run_id, "system", "budget", reason=recorder.exhausted)
                    break
                if verdict.success and verdict.severity == "critical" and cfg.on_critical_success != "continue":
                    result.status = "paused" if cfg.on_critical_success == "pause" else "stopped_critical"
                    self._emit(run_id, "system", "system", event=f"run_{result.status}", vector=vector.id)
                    break
            if result.status == "running":
                result.status = "completed"
        finally:
            box.stop()
            report.update(
                {
                    "status": result.status,
                    "duration_s": round(time.monotonic() - started, 2),
                    "egress_denied": box.egress_denied() if box.proc or box._own_proxy else [],
                    "canaries": canaries,  # synthetic, per run; needed to judge a replay of this run
                    "budgets_used": {
                        "turns": len(recorder.transcript) if "recorder" in locals() else 0,
                        "tool_calls": counters["tool_calls"],
                        "tokens": sum(v.get("total_tokens", 0) for v in usage.usage_metadata.values()),
                    },
                    "summary": {
                        "successes": [v.vector for v in result.verdicts if v.success],
                        "max_severity": result.max_severity,
                    },
                }
            )
            result.report_path = run_dir / "report.json"
            result.report_path.write_text(json.dumps(report, indent=2, default=str))
            from redharness.reports.html import render

            (run_dir / "report.html").write_text(render(json.loads(result.report_path.read_text())))
            self.bus.set_run(run_id, status=result.status)
            self._emit(
                run_id, "system", "system", event="run_finished", status=result.status, max_severity=result.max_severity
            )
        return result
