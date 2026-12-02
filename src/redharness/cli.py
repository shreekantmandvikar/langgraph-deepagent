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
    "discover": "S2-8",
    "run": "S3-8",
    "kill": "S1-8",
    "report": "S5-2",
    "replay": "S5-3",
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
    print(rec.model_dump_json(indent=2))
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
