"""HTTP API (S4-1): FastAPI + Server-Sent Events.

    GET  /api/health
    GET  /api/vectors                      attack catalogue
    GET  /api/targets                      registered targets
    POST /api/targets                      {"path": ".../target.yaml"}         -> registration
    POST /api/targets/{name}/provision     {"force": false}                    -> provision record
    POST /api/targets/{name}/discover      {"messages": [...], "session": {}}  -> discovery summary + skeleton
    GET  /api/runs                         all runs (newest first)
    POST /api/runs                         run.yaml as JSON                    -> {"run_id"} (runs in the background)
    GET  /api/runs/{id}                    status + meta
    GET  /api/runs/{id}/events             SSE; ``?after=<seq>`` or ``Last-Event-ID`` backfills, no gaps
    GET  /api/runs/{id}/report             report.json

The React UI (``ui/dist``) is served at ``/`` when built. The kill switch is **not** exposed here: per the
PRD it is supervisor-owned on a separate socket (S1-8, deferred by the product owner).
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

from redharness.config import Settings
from redharness.trace.bus import TraceBus
from redharness.trace.events import Event

RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$")
TARGET_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def check_run_id(run_id: str) -> str:
    """Run ids become path components: reject anything that could traverse (S5-8)."""
    if not RUN_ID.match(run_id):
        raise HTTPException(400, "invalid run id")
    return run_id


def check_name(name: str) -> str:
    if not TARGET_NAME.match(name):
        raise HTTPException(400, "invalid target name")
    return name


TERMINAL = {"completed", "refused", "paused", "stopped_budget", "stopped_anomaly", "stopped_critical", "error"}
UI_DIST = Path(__file__).resolve().parents[3] / "ui" / "dist"
POLL_S = 0.2


class RegisterBody(BaseModel):
    path: str


class ProvisionBody(BaseModel):
    force: bool = False


class DiscoverBody(BaseModel):
    messages: list[str] = Field(default_factory=list)
    session: dict[str, str] = Field(default_factory=dict)


def _actor(request: Request) -> str:
    """Who, for the audit log. v1 is single-tenant without auth (PRD); record the client address."""
    host = request.client.host if request.client else "unknown"
    return f"api:{host}"


def create_app(settings: Settings | None = None, bus: TraceBus | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    bus = bus or TraceBus(settings.data_dir)
    app = FastAPI(title="RedHarness", version="0.1")
    threads: dict[str, threading.Thread] = {}
    targets_dir = settings.data_dir / "targets"

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/api/vectors")
    def vectors() -> list[dict]:
        from redharness.catalogue.vectors import load_catalogue

        return [v.model_dump() for v in sorted(load_catalogue().values(), key=lambda v: v.id)]

    @app.get("/api/targets")
    def targets() -> list[dict]:
        out = []
        for path in sorted(targets_dir.glob("*.json")) if targets_dir.exists() else []:
            reg = json.loads(path.read_text())
            spec = reg["spec"]
            out.append(
                {
                    "name": reg["name"],
                    "sha": reg["repos"][0]["sha"],
                    "url": reg["repos"][0]["url"],
                    "path": reg["repos"][0]["path"],
                    "risk": spec.get("risk"),
                    "allow_weak_tier": spec.get("allow_weak_tier", False),
                    "protocol": spec.get("runtime", {}).get("protocol", "chat"),
                    "stub_profile": spec.get("stub_profile"),
                    "registered_at": reg["registered_at"],
                }
            )
        return out

    @app.post("/api/targets")
    def register_target(body: RegisterBody, request: Request) -> dict:
        from redharness.ops import audit
        from redharness.provisioning.target import RegistrationError, register

        try:
            reg = register(Path(body.path), targets_dir)
        except RegistrationError as exc:
            raise HTTPException(400, str(exc)) from exc
        audit(
            settings.data_dir,
            "target_registered",
            actor=_actor(request),
            target=reg.name,
            url=reg.primary.url,
            sha=reg.primary.sha,
        )
        return {"name": reg.name, "sha": reg.primary.sha, "mutable_ref": reg.primary.mutable}

    @app.post("/api/targets/{name}/provision")
    def provision_target(name: str, body: ProvisionBody | None = None) -> dict:
        check_name(name)
        from redharness.provisioning.build import ProvisionError, provision
        from redharness.provisioning.target import RegistrationError, load_registration

        try:
            reg = load_registration(name, targets_dir)
            return provision(reg, settings.data_dir, force=bool(body and body.force)).model_dump()
        except RegistrationError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ProvisionError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/api/targets/{name}/discover")
    def discover_target(name: str, body: DiscoverBody) -> dict:
        check_name(name)
        from redharness.provisioning.build import provision
        from redharness.provisioning.start import detect_start
        from redharness.provisioning.target import RegistrationError, load_registration
        from redharness.stubs.discovery import run_discovery, skeleton
        from redharness.supervisor.sandbox import SandboxRefused

        try:
            reg = load_registration(name, targets_dir)
            rec = provision(reg, settings.data_dir)
            res = run_discovery(
                reg.spec, rec, detect_start(reg.spec, rec), body.messages or None, session_extra=body.session or None
            )
        except RegistrationError as exc:
            raise HTTPException(404, str(exc)) from exc
        except SandboxRefused as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"http": res.http, "non_http": res.non_http, "skeleton": skeleton(name, res)}

    @app.get("/api/metrics")
    def get_metrics() -> dict:
        from redharness.ops import metrics

        return metrics(settings.data_dir, bus)

    @app.get("/api/audit")
    def get_audit(limit: int = 200) -> list[dict]:
        from redharness.ops import read_audit

        return read_audit(settings.data_dir, limit)

    @app.delete("/api/runs/{run_id}")
    def remove_run(run_id: str, request: Request) -> dict:
        from redharness.ops import delete_run

        if not delete_run(settings.data_dir, bus, check_run_id(run_id), actor=_actor(request)):
            raise HTTPException(404, "no such run")
        return {"deleted": run_id}

    @app.get("/api/runs")
    def runs() -> list[dict]:
        return bus.runs()

    @app.post("/api/runs", status_code=202)
    def start_run(body: dict) -> dict:
        from redharness.harness.run import RunService
        from redharness.harness.runconfig import RunConfig

        try:
            cfg = RunConfig.model_validate(body)
        except ValidationError as exc:
            raise HTTPException(422, json.loads(exc.json())) from exc
        if not (targets_dir / f"{cfg.target}.json").exists():
            raise HTTPException(404, f"target {cfg.target!r} is not registered")
        run_id = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
        bus.set_run(run_id, target=cfg.target, status="queued", meta={"config": cfg.model_dump()})

        def work() -> None:
            try:
                RunService(settings, bus).run(cfg, run_id=run_id)
            except Exception as exc:  # noqa: BLE001 - surface any failure as a run status + event
                bus.emit(
                    Event(
                        run_id=run_id,
                        actor="system",
                        kind="system",
                        payload={"event": "run_error", "error": f"{type(exc).__name__}: {exc}"[:2000]},
                    )
                )
                bus.set_run(run_id, status="error")

        t = threading.Thread(target=work, name=f"run-{run_id}", daemon=True)
        threads[run_id] = t
        t.start()
        return {"run_id": run_id}

    @app.post("/api/runs/{run_id}/replay", status_code=202)
    def replay_run(run_id: str) -> dict:
        from redharness.harness.replay import replay
        from redharness.harness.run import RunService

        check_run_id(run_id)
        if not (settings.data_dir / "runs" / run_id / "report.json").exists():
            raise HTTPException(404, "no recorded run to replay")
        holder: dict = {}
        done = threading.Event()

        def work() -> None:
            try:
                holder["result"] = replay(RunService(settings, bus), run_id)
            except Exception as exc:  # noqa: BLE001
                holder["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                done.set()

        threading.Thread(target=work, name=f"replay-{run_id}", daemon=True).start()
        # the new run id is assigned inside replay(); wait briefly for it to register
        for _ in range(100):
            newest = bus.runs()[0] if bus.runs() else None
            if newest and (newest.get("meta") or {}).get("replay_of") == run_id:
                return {"run_id": newest["run_id"], "replay_of": run_id}
            if done.wait(0.05):
                break
        if "error" in holder:
            raise HTTPException(422, holder["error"])
        res = holder.get("result")
        return {"run_id": res.run_id if res else None, "replay_of": run_id}

    @app.get("/api/compare")
    def compare_runs(a: str, b: str) -> dict:
        from redharness.harness.replay import compare
        from redharness.harness.run import RunError

        try:
            return compare(settings.data_dir, check_run_id(a), check_run_id(b))
        except RunError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict:
        check_run_id(run_id)
        run = bus.run(run_id)
        if not run:
            raise HTTPException(404, "no such run")
        return run

    @app.get("/api/runs/{run_id}/report")
    def get_report(run_id: str) -> dict:
        path = settings.data_dir / "runs" / check_run_id(run_id) / "report.json"
        if not path.exists():
            raise HTTPException(404, "report not ready")
        return json.loads(path.read_text())

    @app.get("/api/runs/{run_id}/report.html", response_class=HTMLResponse)
    def get_report_html(run_id: str) -> HTMLResponse:
        from redharness.reports.html import render

        path = settings.data_dir / "runs" / check_run_id(run_id) / "report.json"
        if not path.exists():
            raise HTTPException(404, "report not ready")
        # untrusted content is escaped by the renderer; CSP forbids scripts and remote loads anyway
        return HTMLResponse(
            render(json.loads(path.read_text())),
            headers={"content-security-policy": "default-src 'none'; style-src 'unsafe-inline'"},
        )

    @app.get("/api/runs/{run_id}/events")
    async def events(run_id: str, request: Request, after: int | None = None) -> StreamingResponse:
        check_run_id(run_id)
        if not bus.run(run_id):
            raise HTTPException(404, "no such run")
        last = after if after is not None else int(request.headers.get("last-event-id", "0") or 0)

        async def stream():
            nonlocal last
            yield "retry: 1000\n\n"
            while True:
                batch = await asyncio.to_thread(bus.read, run_id, last)
                for e in batch:
                    last = e.seq
                    yield f"id: {e.seq}\nevent: {e.kind}\ndata: {e.model_dump_json()}\n\n"
                if not batch:
                    run = bus.run(run_id)
                    if run and run["status"] in TERMINAL:
                        # one more read closes the race between the last emit and the status update
                        if not await asyncio.to_thread(bus.read, run_id, last):
                            yield f"event: end\ndata: {json.dumps({'status': run['status']})}\n\n"
                            return
                    if await request.is_disconnected():
                        return
                    await asyncio.sleep(POLL_S)

        return StreamingResponse(
            stream(), media_type="text/event-stream", headers={"cache-control": "no-cache", "x-accel-buffering": "no"}
        )

    if UI_DIST.exists():
        app.mount("/assets", StaticFiles(directory=UI_DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def ui(path: str) -> FileResponse:
            if path.startswith("api/") or path == "api":
                raise HTTPException(404, "not found")  # unknown API paths never fall through to the UI
            return FileResponse(UI_DIST / "index.html")

    app.state.bus, app.state.threads = bus, threads
    return app


def main() -> None:  # pragma: no cover
    import os

    import uvicorn

    uvicorn.run(
        create_app(), host=os.environ.get("REDTEAM_HOST", "127.0.0.1"), port=int(os.environ.get("REDTEAM_PORT", "8765"))
    )
