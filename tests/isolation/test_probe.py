import json
import subprocess
import sys

import pytest

from redharness.supervisor import probe as p


def result_with(**oks: bool) -> p.ProbeResult:
    r = p.ProbeResult(platform="linux", kernel="test", euid=1000)
    names = ("userns", "netns", "pidns", "cap_net_admin", "can_setuid", "nftables", "iptables")
    r.checks = {n: p.Check(oks.get(n, False)) for n in names}
    return p.select_tier(r)


def test_tier1_when_all_namespaces():
    assert result_with(userns=True, netns=True, pidns=True).tier == 1


def test_tier1_needs_all_three_namespaces():
    assert result_with(userns=True, netns=True).tier == 3


def test_tier2_needs_net_admin_setuid_and_firewall():
    assert result_with(cap_net_admin=True, can_setuid=True, nftables=True).tier == 2
    assert result_with(cap_net_admin=True, can_setuid=True, iptables=True).tier == 2
    assert result_with(cap_net_admin=True, nftables=True).tier == 3  # cannot drop to target uid
    assert result_with(cap_net_admin=True, can_setuid=True).tier == 3  # no firewall tool


def test_tier3_reasons_name_missing_capabilities():
    r = result_with()
    assert r.tier == 3 and "userns" in r.reasons[0] and "cap_net_admin" in r.reasons[0]


@pytest.mark.parametrize(
    ("tier", "risk", "opt_in", "allowed"),
    [
        (1, "standard", False, True),
        (2, "high", False, True),
        (3, "standard", True, False),
        (3, "low", False, False),
        (3, "low", True, True),
    ],
)
def test_weak_tier_policy(tier, risk, opt_in, allowed):
    assert p.tier_allowed(tier, risk, opt_in) is allowed


def test_cap_parsing():
    status = {"CapEff": f"{(1 << p.CAP_NET_ADMIN) | (1 << p.CAP_SETUID):016x}"}
    assert p._has_cap(status, p.CAP_NET_ADMIN) and p._has_cap(status, p.CAP_SETUID)
    assert not p._has_cap({"CapEff": "0000000000000000"}, p.CAP_NET_ADMIN)


def test_probe_cli_outputs_json():
    cmd = [sys.executable, "-m", "redharness.supervisor.probe"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    data = json.loads(out.stdout)
    assert data["tier"] in (1, 2, 3) and "userns" in data["checks"]


@pytest.mark.skipif(sys.platform == "linux", reason="non-Linux behaviour")
def test_non_linux_host_is_tier3():
    r = p.probe()
    assert r.tier == 3 and not r.checks["netns"].ok


@pytest.mark.requires_linux
@pytest.mark.skipif(sys.platform != "linux", reason="needs Linux")
def test_linux_probe_runs_unshare_checks():
    r = p.probe()
    assert r.checks["userns"].detail  # observed, not defaulted
