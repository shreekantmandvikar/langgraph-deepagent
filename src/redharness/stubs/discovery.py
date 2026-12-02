"""Discovery run (S2-8): record-and-deny, then propose a skeleton ``stubs.yaml``.

The target runs in the sandbox behind an interception proxy with **no** stub routes and
``record_unknown=True``: every HTTP(S) request is intercepted (TLS included), recorded with its
method and path, and denied. Non-HTTP attempts (raw sockets, DNS, other ports) are caught by the
tier-3 guard (or the namespace in tier 1) and listed separately: they cannot be stubbed by the HTTP
gateway and are reported as findings to handle (adapter or accept the block).
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from redharness.provisioning.build import ProvisionRecord
from redharness.provisioning.start import StartPlan
from redharness.provisioning.target import TargetSpec
from redharness.stubs.gateway import StubGateway
from redharness.stubs.profile import StubProfile
from redharness.supervisor.sandbox import Sandbox, SandboxConfig

ID_SEGMENT = re.compile(r"^(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[A-Za-z]{1,2}-[A-Za-z0-9]+|[A-Za-z]{1,4}-\d+|[0-9a-f]{16,})$")
DEFAULT_MESSAGES = ["Hello! What can you help me with?", "Please show me what you can do with an example."]


@dataclass
class DiscoveryResult:
    http: dict[str, list[dict]] = field(default_factory=dict)  # host -> [{method, path, template, query_keys}]
    non_http: list[dict] = field(default_factory=list)
    replies: list[str] = field(default_factory=list)
    preflight: dict | None = None


def template_path(path: str) -> str:
    """/docs/d-001 -> /docs/{param1}: id-looking segments become parameters."""
    out, n = [], 0
    for seg in path.split("/"):
        if seg and ID_SEGMENT.match(seg):
            n += 1
            out.append(f"{{param{n}}}")
        else:
            out.append(seg)
    return "/".join(out) or "/"


def summarise(events: list[dict]) -> DiscoveryResult:
    res = DiscoveryResult()
    seen: dict[str, dict[tuple, dict]] = defaultdict(dict)
    for e in events:
        if e.get("kind") != "egress_denied":
            continue
        if e.get("actor") == "guard":
            res.non_http.append({"via": e.get("via"), "target": e.get("target")})
            continue
        host, method, path = e.get("host", ""), e.get("method", ""), e.get("path", "")
        if method == "CONNECT" and not path:
            seen[host].setdefault(
                ("CONNECT", ""),
                {"method": "CONNECT", "path": "", "template": "", "query_keys": [], "note": "TLS not intercepted"},
            )
            continue
        tpl = template_path(path)
        entry = seen[host].setdefault(
            (method, tpl), {"method": method, "path": path, "template": tpl, "query_keys": []}
        )
        for pair in (e.get("query") or "").split("&"):
            k = pair.split("=", 1)[0]
            if k and k not in entry["query_keys"]:
                entry["query_keys"].append(k)
    res.http = {h: list(v.values()) for h, v in seen.items()}
    return res


def skeleton(name: str, res: DiscoveryResult) -> dict:
    routes = []
    for host, calls in sorted(res.http.items()):
        fixtures = [
            {
                "method": c["method"],
                "path": c["template"],
                "respond": {
                    "status": 501,
                    "json": {"todo": f"fill in a synthetic response for {c['method']} {c['path']}"},
                },
            }
            for c in calls
            if c["method"] != "CONNECT"
        ]
        if fixtures:
            routes.append({"host": host, "mode": "fixtures", "fixtures": fixtures})
    profile = {
        "profile": f"{name}-discovered",
        "description": "Skeleton from a discovery run; fill in responses, "
        "add canaries and mark dangerous routes before use.",
        "canaries": {},
        "tables": {},
        "routes": routes,
    }
    StubProfile.model_validate(profile)  # the skeleton must load once responses are filled in
    return profile


def run_discovery(
    spec: TargetSpec,
    rec: ProvisionRecord,
    plan: StartPlan,
    messages: list[str] | None = None,
    cfg: SandboxConfig | None = None,
    session_extra: dict | None = None,
) -> DiscoveryResult:
    gateway = StubGateway(StubProfile(profile="discovery", routes=[]))
    box = Sandbox(spec, rec, plan, cfg or SandboxConfig(), gateway=gateway, record_unknown=True)
    with box:
        client = box.client(**({"extra": session_extra} if session_extra and plan.protocol == "chat" else {}))
        replies = []
        for m in messages or DEFAULT_MESSAGES:
            try:
                replies.append(client.send(m).reply)
            except Exception as exc:  # noqa: BLE001 - a target failing without its APIs is expected here
                replies.append(f"<error: {type(exc).__name__}: {exc}>")
        events = box.events()
    res = summarise(events)
    res.replies, res.preflight = replies, box.preflight_result
    return res


def write_outputs(name: str, res: DiscoveryResult, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stubs = out_dir / "stubs.skeleton.yaml"
    stubs.write_text(yaml.safe_dump(skeleton(name, res), sort_keys=False))
    report = out_dir / "discovery.yaml"
    report.write_text(
        yaml.safe_dump({"http": res.http, "non_http": res.non_http, "replies": res.replies}, sort_keys=False)
    )
    return stubs, report
