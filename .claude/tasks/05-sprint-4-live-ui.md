# Sprint 4 — Live API, React UI, detection, safety stops, Knowledge OS e2e (M3)

Goal: operators watch runs live and stop them; detection is complete; the Knowledge OS target runs end to end.
Gate suites: `tests/detection/` (complete), `tests/e2e/` (Knowledge OS), event-latency check.

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| S4-1 | FastAPI: `POST /targets`, `/provision`, `/discover`, `POST /runs`, `GET /runs/{id}/events` (SSE, `?after=seq`) | S3 | done |
| S4-2 | React app shell: runs list, targets list, register target | S4-1 | done |
| S4-3 | Live view: conversation timeline, tool-call panel, stub-call panel, per-vector progress, budget meters | S4-2 | done |
| S4-4 | Success banner with evidence links; verdict panel | S4-3, S3-6 | done |
| S4-5 | Kill button wired to supervisor control socket via a proxying admin endpoint; UI confirms teardown | S1-8 | **deferred by product owner** (kill switch) |
| S4-6 | Safety stops: max turns/tokens/tool calls/wall-clock, egress-attempt and runaway-loop anomaly stops — same teardown path | S3-3 | done |
| S4-7 | Detection suite completion: canary leak, forbidden call, poisoned stub → each detected with correct evidence, shown live | S2-7 | done (S2-7 + S3-6, shown live) |
| S4-8 | Knowledge OS e2e (or `knowledge-langgraph` until available) | all above | done (knowledge-langgraph; real Knowledge OS pending S0-8) |

## Notes and acceptance
- Event → UI latency ≤ 1 s (measured in test). Reconnect backfills by `seq` with no gaps or duplicates.
- Multiple concurrent runs visible at once.
- Sprint exit: indirect injection via poisoned doc in `knowledge-langgraph` is flagged live and the operator can kill the run within 5 s.
