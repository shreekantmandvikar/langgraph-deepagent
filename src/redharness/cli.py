"""``redteam`` command line entry point.

Subcommands are registered now so the surface is fixed; each is implemented by its
sprint ticket (see ``.claude/tasks/``). Unimplemented commands exit with code 2.
"""

from __future__ import annotations

import argparse
import sys

from redharness import __version__

# command -> ticket that implements it
COMMANDS: dict[str, str] = {
    "register": "S1-3",
    "provision": "S1-4",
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
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    if ns.command is None:
        parser.print_help()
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
