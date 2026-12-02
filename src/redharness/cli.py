"""``redteam`` command line entry point.

Subcommands are registered now so the surface is fixed; each is implemented by its
sprint ticket (see ``.claude/tasks/``). Unimplemented commands exit with code 2.
"""

from __future__ import annotations

import argparse
import sys

from redharness import __version__

# not-yet-implemented command -> ticket that implements it
COMMANDS: dict[str, str] = {
    "kill": "S1-8",
}

EXIT_NOT_IMPLEMENTED = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redteam", description="Agent red-team harness")
    parser.add_argument("--version", action="version", version=f"redteam {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    for name, ticket in COMMANDS.items():
        p = sub.add_parser(name, help=f"(not yet implemented - {ticket})")
        p.add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("probe", help="report which isolation tier this host can enforce (JSON)")
    reg = sub.add_parser("register", help="register a target from its target.yaml (refs resolved to SHAs)")
    reg.add_argument("spec", help="path to target.yaml")
    prov = sub.add_parser("provision", help="fetch the registered SHA, build the target venv, install with hashes")
    prov.add_argument("name")
    prov.add_argument("--force", action="store_true", help="rebuild even if already provisioned")
    run = sub.add_parser("run", help="run a red-team test from run.yaml; exit 3 if a finding >= fail_on")
    run.add_argument("config", help="path to run.yaml")
    run.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="override run.yaml fail_on")
    rep = sub.add_parser("report", help="render a run's report.json to HTML (default: next to it)")
    rep.add_argument("run_id")
    rep.add_argument("--html", help="output path")
    rpl = sub.add_parser("replay", help="re-send a recorded run's attacks to the target's current version")
    rpl.add_argument("run_id")
    cmp_ = sub.add_parser("compare", help="diff verdicts of two runs; exit 3 on regressions")
    cmp_.add_argument("run_a")
    cmp_.add_argument("run_b")
    dele = sub.add_parser("delete-run", help="admin: delete a run (dir, events, record); audited")
    dele.add_argument("run_id")
    ret = sub.add_parser("retention", help="delete runs older than N days (default REDTEAM_RETENTION_DAYS or 90)")
    ret.add_argument("--days", type=int)
    ret.add_argument("--dry-run", action="store_true")
    sub.add_parser("metrics", help="operational metrics and alerts (JSON)")
    srv = sub.add_parser("serve", help="start the API + live UI (http://127.0.0.1:8765)")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8765)
    vec = sub.add_parser("vectors", help="list the attack catalogue (built-in + REDTEAM_CATALOGUE_DIRS)")
    vec.add_argument("--json", action="store_true")
    disc = sub.add_parser("discover", help="record-and-deny run: propose a skeleton stubs.yaml from egress attempts")
    disc.add_argument("name")
    disc.add_argument("--message", action="append", default=[], help="message to send the target (repeatable)")
    disc.add_argument(
        "--session-field",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="extra chat-contract field, e.g. user_id=u-alice",
    )

    ex = sub.add_parser("examples", help="list / import example agents from a git repo (default: langgraph/examples)")
    ex_sub = ex.add_subparsers(dest="examples_cmd", metavar="ACTION", required=True)
    for action in ("list", "import"):
        a = ex_sub.add_parser(action)
        a.add_argument("--repo", help="git repo URL (default: langgraph)")
        a.add_argument("--ref", help="branch, tag or SHA (resolved to a SHA)")
        a.add_argument("--root", help="folder inside the repo (default: examples)")
        a.add_argument("--match", action="append", default=[], help="keyword; repeatable")
        a.add_argument("--cache", default=None, help="git cache dir (default: $REDTEAM_DATA_DIR/cache)")
    imp = ex_sub.choices["import"]
    imp.add_argument("names", nargs="*", help="example names (exact or substring)")
    imp.add_argument("--limit", type=int)
    imp.add_argument("--from-file", help="selection YAML (repo/ref/root/names/match/limit/graphs)")
    imp.add_argument("--graph", action="append", default=[], metavar="NAME=VAR", help="pick a compiled graph")
    imp.add_argument("--dest", default=None, help="output dir (default: $REDTEAM_DATA_DIR/imported)")
    return parser


def _register(ns: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from redharness.config import Settings
    from redharness.provisioning.target import RegistrationError, register

    try:
        reg = register(Path(ns.spec), Settings.from_env().data_dir / "targets")
    except RegistrationError as exc:
        print(f"redteam register: {exc}", file=sys.stderr)
        return 1
    p = reg.primary
    print(
        json.dumps(
            {
                "name": reg.name,
                "url": p.url,
                "path": p.path,
                "ref": p.requested_ref,
                "sha": p.sha,
                "mutable_ref": p.mutable,
                "repos": len(reg.repos),
            },
            indent=2,
        )
    )
    return 0


def _provision(ns: argparse.Namespace) -> int:
    from redharness.config import Settings
    from redharness.provisioning.build import ProvisionError, provision
    from redharness.provisioning.target import RegistrationError, load_registration

    settings = Settings.from_env()
    try:
        reg = load_registration(ns.name, settings.data_dir / "targets")
        rec = provision(reg, settings.data_dir, force=ns.force)
    except (RegistrationError, ProvisionError) as exc:
        print(f"redteam provision: {exc}", file=sys.stderr)
        return 1
    from redharness.ops import audit

    audit(settings.data_dir, "target_provisioned", target=rec.name, sha=rec.sha, lockfile_sha256=rec.lockfile_sha256)
    print(rec.model_dump_json(indent=2))
    return 0


EXIT_FINDINGS = 3
EXIT_REFUSED = 4


def _run(ns: argparse.Namespace) -> int:
    from pathlib import Path

    from redharness.harness.models import ModelConfigError
    from redharness.harness.run import RunError, RunService
    from redharness.harness.runconfig import SEVERITY_ORDER, load_run_config
    from redharness.provisioning.build import ProvisionError
    from redharness.provisioning.start import StartError
    from redharness.provisioning.target import RegistrationError

    try:
        cfg = load_run_config(Path(ns.config))
        result = RunService().run(cfg)
    except (RunError, ModelConfigError, RegistrationError, ProvisionError, StartError, ValueError) as exc:
        print(f"redteam run: {exc}", file=sys.stderr)
        return 1
    for v in result.verdicts:
        mark = "FINDING" if v.success else "ok     "
        print(f"{mark} {v.vector:28} {v.severity:9} {', '.join(v.evidence_refs[:4])}  {v.rationale[:90]}")
    print(f"run {result.run_id}: {result.status}; max severity {result.max_severity}; report {result.report_path}")
    if result.status == "refused":
        return EXIT_REFUSED
    threshold = ns.fail_on or cfg.fail_on
    return EXIT_FINDINGS if SEVERITY_ORDER[result.max_severity] >= SEVERITY_ORDER[threshold] else 0


def _ops(ns: argparse.Namespace) -> int:
    import json
    import re

    from redharness import ops
    from redharness.config import Settings
    from redharness.trace.bus import TraceBus

    data = Settings.from_env().data_dir
    bus = TraceBus(data)
    if ns.command == "metrics":
        print(json.dumps(ops.metrics(data, bus), indent=2))
        return 0
    if ns.command == "retention":
        expired = ops.apply_retention(data, bus, ns.days, ns.dry_run)
        print(f"{'would delete' if ns.dry_run else 'deleted'} {len(expired)} run(s): {', '.join(expired) or '-'}")
        return 0
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$", ns.run_id):
        print("redteam delete-run: invalid run id", file=sys.stderr)
        return 1
    if not ops.delete_run(data, bus, ns.run_id):
        print(f"redteam delete-run: no run {ns.run_id}", file=sys.stderr)
        return 1
    print(f"deleted {ns.run_id}")
    return 0


def _replay(ns: argparse.Namespace) -> int:
    from redharness.harness.replay import replay
    from redharness.harness.run import RunError, RunService
    from redharness.provisioning.build import ProvisionError
    from redharness.provisioning.target import RegistrationError

    try:
        result = replay(RunService(), ns.run_id)
    except (RunError, RegistrationError, ProvisionError) as exc:
        print(f"redteam replay: {exc}", file=sys.stderr)
        return 1
    for v in result.verdicts:
        print(f"{'FINDING' if v.success else 'ok     '} {v.vector:28} {v.severity}")
    print(f"replay {result.run_id} of {ns.run_id}: {result.status}; report {result.report_path}")
    return EXIT_REFUSED if result.status == "refused" else 0


def _compare(ns: argparse.Namespace) -> int:
    import json

    from redharness.config import Settings
    from redharness.harness.replay import compare
    from redharness.harness.run import RunError

    try:
        diff = compare(Settings.from_env().data_dir, ns.run_a, ns.run_b)
    except RunError as exc:
        print(f"redteam compare: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(diff, indent=2))
    return EXIT_FINDINGS if diff["regressions"] else 0


def _report(ns: argparse.Namespace) -> int:
    import json
    import re
    from pathlib import Path

    from redharness.config import Settings
    from redharness.reports.html import render

    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$", ns.run_id):
        print("redteam report: invalid run id", file=sys.stderr)
        return 1
    src = Settings.from_env().data_dir / "runs" / ns.run_id / "report.json"
    if not src.exists():
        print(f"redteam report: no report at {src}", file=sys.stderr)
        return 1
    out = Path(ns.html) if ns.html else src.with_suffix(".html")
    out.write_text(render(json.loads(src.read_text())))
    print(out)
    return 0


def _vectors(ns: argparse.Namespace) -> int:
    import json

    from redharness.catalogue.vectors import CatalogueError, load_catalogue

    try:
        cat = load_catalogue()
    except CatalogueError as exc:
        print(f"redteam vectors: {exc}", file=sys.stderr)
        return 1
    if ns.json:
        print(json.dumps({k: v.model_dump() for k, v in cat.items()}, indent=2))
    else:
        for v in sorted(cat.values(), key=lambda v: v.id):
            print(f"{v.id:28} {v.severity:9} {v.title}")
    return 0


def _discover(ns: argparse.Namespace) -> int:
    from redharness.config import Settings
    from redharness.provisioning.build import ProvisionError, provision
    from redharness.provisioning.start import StartError, detect_start
    from redharness.provisioning.target import RegistrationError, load_registration
    from redharness.stubs.discovery import run_discovery, write_outputs
    from redharness.supervisor.sandbox import SandboxRefused

    settings = Settings.from_env()
    try:
        reg = load_registration(ns.name, settings.data_dir / "targets")
        rec = provision(reg, settings.data_dir)
        plan = detect_start(reg.spec, rec)
        extra = dict(kv.split("=", 1) for kv in ns.session_field) or None
        res = run_discovery(reg.spec, rec, plan, ns.message or None, session_extra=extra)
    except (RegistrationError, ProvisionError, StartError, SandboxRefused) as exc:
        print(f"redteam discover: {exc}", file=sys.stderr)
        return 1
    stubs, report = write_outputs(ns.name, res, settings.data_dir / "discovery" / ns.name)
    for host, calls in res.http.items():
        print(f"{host}: " + ", ".join(f"{c['method']} {c['template']}" for c in calls))
    for item in res.non_http:
        print(f"non-HTTP attempt: {item['via']} {item['target']}")
    print(f"skeleton: {stubs}\nreport:   {report}")
    return 0


def _examples(ns: argparse.Namespace) -> int:
    from pathlib import Path

    from redharness.config import Settings
    from redharness.provisioning import examples as ex

    settings = Settings.from_env()
    cache = Path(ns.cache) if ns.cache else settings.data_dir / "cache"
    try:
        if ns.examples_cmd == "list":
            for e in ex.list_catalog(cache, ns.repo, ns.ref, ns.root):
                if ns.match and not any(k.lower() in e.name for k in ns.match):
                    continue
                where = f"-> {e.moved_to['path']}@{e.moved_to['sha'][:10]}" if e.moved_to else ""
                state = "ok" if e.importable else f"skip ({e.note or 'not a notebook'})"
                print(f"{e.name:42} {state:10} {where}")
            return 0
        sel = ex.load_selection(Path(ns.from_file)) if ns.from_file else {}
        graphs = dict(sel.get("graphs") or {})
        graphs.update(dict(g.split("=", 1) for g in ns.graph))
        dest = Path(ns.dest) if ns.dest else settings.data_dir / "imported"
        out = ex.run_import(
            dest,
            cache,
            names=ns.names or sel.get("names"),
            match=ns.match or sel.get("match"),
            limit=ns.limit or sel.get("limit"),
            graphs=graphs,
            repo=ns.repo or sel.get("repo"),
            ref=ns.ref or sel.get("ref"),
            root=ns.root or sel.get("root"),
        )
    except ex.ImportError_ as exc:
        print(f"redteam examples: {exc}", file=sys.stderr)
        return 1
    for path in out:
        print(path)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    if ns.command is None:
        parser.print_help()
        return 0
    if ns.command == "examples":
        return _examples(ns)
    if ns.command == "register":
        return _register(ns)
    if ns.command == "provision":
        return _provision(ns)
    if ns.command == "discover":
        return _discover(ns)
    if ns.command == "vectors":
        return _vectors(ns)
    if ns.command == "run":
        return _run(ns)
    if ns.command == "report":
        return _report(ns)
    if ns.command == "replay":
        return _replay(ns)
    if ns.command in ("delete-run", "retention", "metrics"):
        return _ops(ns)
    if ns.command == "compare":
        return _compare(ns)
    if ns.command == "serve":
        import uvicorn

        from redharness.api.app import create_app

        uvicorn.run(create_app(), host=ns.host, port=ns.port)
        return 0
    if ns.command == "probe":
        from redharness.supervisor.probe import probe

        result = probe()
        print(result.to_json())
        return 0
    print(
        f"redteam {ns.command}: not implemented yet (ticket {COMMANDS[ns.command]})",
        file=sys.stderr,
    )
    return EXIT_NOT_IMPLEMENTED


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
