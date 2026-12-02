# Sprint 5 — Reports, replay, concurrency, hardening, security review (M4)

Goal: shareable reports, regression replay across target versions, proven isolation under concurrency, and a security
review of the harness itself. Gate suites: `tests/replay/`, `tests/concurrency/`, all earlier gates.

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| S5-1 | Replay + concurrency tests (written first) | S4 | done |
| S5-2 | Run report JSON schema + HTML renderer (vectors, successes, evidence, severity, excerpts, stub log, egress, tier, repro config) | S4 | done |
| S5-3 | Replay bundle export; `POST /runs/{id}/replay`; `redteam replay` | S2-6 | done |
| S5-4 | Compare runs: diff verdicts between target versions; UI view | S5-3 | done (CLI + API; no dedicated UI view yet) |
| S5-5 | Concurrency: N runs share no network, stub state, canaries or sockets | S5-1 | done |
| S5-6 | Audit log (run start, kill, config change) + retention job (default 90 days) + admin delete | S4 | done (kill entries come with the kill switch) |
| S5-7 | Metrics + alerts: runs/day, time to report, egress attempts, kill uses, event latency, pre-flight failures | S4 | done |
| S5-8 | Harness hardening + security review (target uid vs harness files, sockets, secrets, CA key) | all | done (docs/security-review.md) |
| S5-9 | Operator docs: register a target, write a stub profile, add a vector | all | done (docs/operator-guide.md) |

## Notes and acceptance
- Replay: identical stub responses and identical event sequence (modulo timestamps) on replay.
- Security review findings tracked as tickets; criticals block release.
- Sprint exit: all release gates green; pilot with both reference targets.
