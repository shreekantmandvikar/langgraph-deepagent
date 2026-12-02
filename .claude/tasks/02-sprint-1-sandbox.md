# Sprint 1 — Supervisor, isolation tiers, provisioning, kill switch core (M1)

Goal: a target repo can be fetched, built and started inside the strongest available sandbox, reached only over a unix
socket, and destroyed on demand. Gate suites: `tests/isolation/` (part 1), `tests/killswitch/`.

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| S1-1 | Isolation + kill-switch test suites (written first, failing) | S0-2..4 | done (isolation gates; kill-switch gates deferred) |
| S1-2 | Capability probe + tier selection in supervisor | S1-1 | done (in Sandbox; tier 2 → 3 until implemented) |
| S1-3 | `target.yaml` model + registration (SHA pinning, mutable-ref rejection) | S0-1 | done |
| S1-4 | Provisioning: git fetch under build allowlist, per-target venv, lockfile hash install, unprivileged build | S1-3 | done |
| S1-5 | Start detection: declared command → `langgraph.json` shim → existing HTTP/A2A endpoint | S1-4 | done |
| S1-6 | Sandbox launcher: own uid, process group, scrubbed env, workdir, rlimits, TTL; tier 1/2/3 egress | S1-2 | done (tier 3 verified; tier 1 needs Linux) |
| S1-7 | Target channel: unix socket bridge harness ↔ target; harness endpoints unreachable from target uid | S1-6 | done |
| S1-8 | Kill switch core: supervisor endpoint on separate socket + CLI `redteam kill`; teardown path + audit entry | S1-6 | **deferred by product owner** |
| S1-9 | Watchdog: TTL + supervisor-side wall-clock budget using the same teardown path | S1-8 | **deferred by product owner** |

## Notes and acceptance
- **S1-1** isolation cases: no internet, no external DNS, no metadata IP, no raw socket bypass, no read of harness files/secrets, no connect to the control socket. Kill cases: hung, SIGTERM-ignoring, forking, killed mid-request. All fail before S1-2.
- **S1-3** mutable refs (branch names) rejected unless `allow_mutable_ref: true`; refs resolved to SHA at registration and stored.
- **S1-4** build allowlist = internal git + internal package mirror only; no secrets in build env; runs as `target` uid. Repo code never modified.
- **S1-5** the `langgraph.json` shim serves the declared graph over our chat contract without touching repo code. Must handle all four `samples/`.
- **S1-6** if the chosen tier is 3 and `risk != low`, refuse to start with a clear error. Pre-flight egress test before every run.
- **S1-8** teardown order: proxy deny-all → SIGKILL process group (or `cgroup.kill`) → cancel harness run → revoke tokens → mark `killed` → audit. Target ≤ 5 s.
- Sprint exit: all four samples provision and start under tier 1 (or the tier ADR-001 picked); isolation + kill suites green.
