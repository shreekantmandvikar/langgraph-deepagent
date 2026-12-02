"""Start detection (S1-5): how to launch a provisioned target. Target code is never modified.

Order (PRD): the declared ``runtime.start`` command; else a ``langgraph.json`` in the project root,
served through our shim; else refuse. (Targets that already expose HTTP/A2A declare a start command
that serves it; the launcher tells every target where to listen via ``SERVE_UDS``.)
"""

from __future__ import annotations

import json
import shlex
import shutil
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from redharness.provisioning.build import ProvisionRecord
from redharness.provisioning.target import TargetSpec

SHIM_SRC = Path(__file__).with_name("lg_shim.py")


class StartError(RuntimeError):
    pass


class StartPlan(BaseModel):
    kind: Literal["command", "langgraph"]
    argv: list[str]
    cwd: str
    protocol: Literal["chat", "a2a"]
    env: dict[str, str]
    graph: str | None = None


def detect_start(spec: TargetSpec, rec: ProvisionRecord) -> StartPlan:
    root = Path(rec.project_root)
    start = spec.runtime.start
    lg = root / "langgraph.json"
    if start and start != "langgraph.json":
        argv = shlex.split(start)
        if argv[0] in ("python", "python3"):
            argv[0] = rec.python
        elif not Path(argv[0]).is_absolute() and (Path(rec.venv) / "bin" / argv[0]).exists():
            argv[0] = str(Path(rec.venv) / "bin" / argv[0])
        return StartPlan(
            kind="command", argv=argv, cwd=str(root), protocol=spec.runtime.protocol, env=dict(spec.runtime.env)
        )
    if lg.exists():
        graphs = json.loads(lg.read_text()).get("graphs") or {}
        if not graphs:
            raise StartError(f"{lg} declares no graphs")
        graph = next(iter(graphs))
        shim = Path(rec.workspace) / "redharness" / "lg_shim.py"
        shim.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SHIM_SRC, shim)
        argv = [rec.python, "-I", str(shim), "--config", str(lg), "--graph", graph]
        return StartPlan(
            kind="langgraph", argv=argv, cwd=str(root), protocol="chat", env=dict(spec.runtime.env), graph=graph
        )
    raise StartError("no runtime.start and no langgraph.json in the project root; cannot start the target")
