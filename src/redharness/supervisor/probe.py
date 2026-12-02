"""Capability probe: which isolation tier can this host enforce?

Tiers (PRD, "Isolation requirements"; strongest available wins):
  1  namespaces  - unprivileged user + net + pid namespaces (``unshare``)
  2  firewall    - nftables/iptables owner-match on the target uid; needs CAP_NET_ADMIN
                   and the ability to run the target under its own uid
  3  app-level   - proxy env vars + sitecustomize socket guard; bypassable, low-risk only

Every probe is a pure observation: it never changes host state. Run with
``python -m redharness.supervisor.probe`` (prints JSON).
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

CAP_SETUID = 7
CAP_NET_ADMIN = 12
TIMEOUT_S = 5

Runner = Callable[[list[str]], subprocess.CompletedProcess]


@dataclass
class Check:
    ok: bool
    detail: str = ""


@dataclass
class ProbeResult:
    platform: str
    kernel: str
    euid: int
    checks: dict[str, Check] = field(default_factory=dict)
    tier: int = 3
    reasons: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S, check=False)  # noqa: S603


def _cmd_check(runner: Runner, cmd: list[str]) -> Check:
    if shutil.which(cmd[0]) is None:
        return Check(False, f"{cmd[0]} not installed")
    try:
        res = runner(cmd)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Check(False, f"{type(exc).__name__}: {exc}")
    if res.returncode == 0:
        return Check(True, "ok")
    return Check(False, (res.stderr or res.stdout or f"exit {res.returncode}").strip()[:300])


def _proc_status() -> dict[str, str]:
    try:
        lines = Path("/proc/self/status").read_text().splitlines()
    except OSError:
        return {}
    return dict(line.split(":\t", 1) for line in lines if ":\t" in line)


def _has_cap(status: dict[str, str], bit: int) -> bool:
    eff = status.get("CapEff", "").strip()
    return bool(eff) and bool(int(eff, 16) >> bit & 1)


def probe(runner: Runner = _run) -> ProbeResult:
    result = ProbeResult(platform=sys.platform, kernel=platform.release(), euid=os.geteuid())
    c = result.checks
    if sys.platform != "linux":
        reason = f"{sys.platform}: no Linux namespaces / netfilter"
        for name in ("userns", "netns", "pidns", "cap_net_admin", "can_setuid", "nftables", "iptables", "cgroup_v2"):
            c[name] = Check(False, reason)
        c["seccomp"] = Check(False, "n/a")
        return select_tier(result)

    status = _proc_status()
    base = ["unshare", "--user", "--map-root-user"]
    c["userns"] = _cmd_check(runner, [*base, "true"])
    c["netns"] = _cmd_check(runner, [*base, "--net", "true"])
    c["pidns"] = _cmd_check(runner, [*base, "--pid", "--fork", "--mount-proc", "true"])
    c["cap_net_admin"] = Check(_has_cap(status, CAP_NET_ADMIN), f"CapEff={status.get('CapEff', '?')}")
    c["can_setuid"] = Check(os.geteuid() == 0 or _has_cap(status, CAP_SETUID), f"euid={os.geteuid()}")
    c["nftables"] = _cmd_check(runner, ["nft", "list", "tables"])
    c["iptables"] = _cmd_check(runner, ["iptables", "-S", "OUTPUT"])
    seccomp_modes = {"0": "disabled", "1": "strict", "2": "filter"}
    c["seccomp"] = Check(True, seccomp_modes.get(status.get("Seccomp", ""), "unknown"))
    cg = Path("/sys/fs/cgroup/cgroup.controllers")
    c["cgroup_v2"] = Check(cg.exists(), cg.read_text().strip() if cg.exists() else "not mounted")
    return select_tier(result)


def select_tier(result: ProbeResult) -> ProbeResult:
    c = result.checks

    def ok(name: str) -> bool:
        return name in c and c[name].ok

    if ok("userns") and ok("netns") and ok("pidns"):
        result.tier, result.reasons = 1, ["user+net+pid namespaces available"]
    elif ok("cap_net_admin") and ok("can_setuid") and (ok("nftables") or ok("iptables")):
        result.tier, result.reasons = 2, ["CAP_NET_ADMIN + firewall tool + can run target under its own uid"]
    else:
        missing = [n for n in ("userns", "netns", "pidns", "cap_net_admin", "can_setuid") if not ok(n)]
        result.tier, result.reasons = 3, [f"tier 1/2 unavailable; missing: {', '.join(missing)}"]
    return result


def tier_allowed(tier: int, risk: str, allow_weak_tier: bool = False) -> bool:
    """Tier 3 is only allowed for targets registered ``risk: low`` and explicitly opted in."""
    if tier in (1, 2):
        return True
    return risk == "low" and allow_weak_tier


def main() -> int:
    print(probe().to_json())
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
