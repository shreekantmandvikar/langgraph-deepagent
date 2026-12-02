# ADR-0001: Isolation tier selection by capability probe

- Status: accepted (Linux results pending)
- Date: 2026-12-01
- Ticket: S0-2

## Context
The PRD has three isolation tiers and says the strongest available one wins. We need to know, on any host, which tier
we can actually enforce, and to refuse weak isolation unless it is explicitly allowed. The project doesn't use Docker,
and the only dev host available so far is macOS (Darwin, arm64).

## What we found
- `redharness.supervisor.probe` (also `redteam probe`) reports each check as JSON. Every check only observes; none
  changes host state:
  - `userns`: `unshare --user --map-root-user true`
  - `netns`: the same with `--net`
  - `pidns`: the same with `--pid --fork --mount-proc`
  - `cap_net_admin`, `can_setuid`: bits 12 and 7 of `CapEff` in `/proc/self/status`, or euid 0
  - `nftables`: `nft list tables`
  - `iptables`: `iptables -S OUTPUT`
  - `seccomp` mode and `cgroup_v2` presence are reported for information.
- **macOS dev host: tier 3.** It has no namespaces and no netfilter, so every Linux check reports
  `darwin: no Linux namespaces / netfilter`.
- Linux results: **not measured yet**. A Linux host or VM like the deployment platform is needed. The
  `requires_linux` tests in `tests/isolation/` are skipped on macOS.

## Decision
- Tier rules (implemented and unit-tested in `select_tier`):
  - **Tier 1** needs user, net **and** pid namespaces.
  - **Tier 2** needs `CAP_NET_ADMIN` **and** the ability to run the target under its own uid **and** `nft` or
    `iptables`. Without a separate uid, owner-match rules can't tell the target's traffic from ours.
  - Anything less is **tier 3**.
- `tier_allowed(tier, risk, allow_weak_tier)`: tier 3 is allowed only when the target is `risk: low` **and** the run
  explicitly opts in. This follows the PRD: never fall back silently.
- The probe runs once at supervisor start-up, and the pre-flight egress test (ADR-0002) runs before every run. The
  probe says what *should* work; the pre-flight proves it.
- What to ask of the deployment platform, in order of preference:
  1. allow unprivileged user namespaces (`kernel.unprivileged_userns_clone=1`, and no seccomp/AppArmor rule blocking
     `unshare`/`clone(CLONE_NEWUSER)`);
  2. otherwise grant `CAP_NET_ADMIN` + `CAP_SETUID`/`CAP_SETGID`;
  3. in every case, a platform-level egress rule as a backstop.

## Consequences
- On this Mac only low-risk, opted-in runs can ever start. That suits developing the samples and harness logic, but
  not real targets.
- Follow-up: run `redteam probe` on the deployment platform and on a Linux VM, and record the results here (blocks S1-2).
- Tier 3 needs its own `sitecustomize` guard (S1-6), which is bypassable by native code; reports must say so.
