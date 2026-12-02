# RedHarness — Delivery Plan Overview

Source of truth for requirements: `prd_red_team.md`. This folder breaks it into sprints and tickets.

## Conventions

- **Sprint = phase. Ticket = one pull request = one commit.** Commit subject starts with the ticket id, e.g. `S1-3: add proxy deny-all mode`.
- A ticket is done when: code + tests merged, its gate tests green, docs/ADR updated if behaviour or a decision changed.
- **Release-gate tests are written before the code they test** (isolation, kill switch, detection). A ticket that adds such code must land its failing test first in the same PR (test commit is squashed into the ticket commit).
- Never weaken the egress block to make something work. If a target can't run under the available tier, the run is refused and reported.
- Library APIs (deepagents, DeepTeam, PyRIT, LangGraph, ADK, A2A) are verified against the installed, pinned version and wrapped behind our own interface. Findings go into `docs/adr/`.
- If a spike contradicts the PRD: stop and ask the product owner.
- Synthetic data only. No real credentials anywhere (fixtures, tests, logs).

## Sprint map

| File | Sprint | Goal | Milestone |
|---|---|---|---|
| `01-sprint-0-spikes.md` | S0 | Spikes, ADRs, scaffold, sample targets | M0 |
| `02-sprint-1-sandbox.md` | S1 | Supervisor, isolation tiers, provisioning, kill switch core | M1 |
| `03-sprint-2-proxy-stubs.md` | S2 | Interception proxy, stub gateway, canaries, discovery run | M1 |
| `04-sprint-3-harness.md` | S3 | Trace bus, catalogue, orchestrator/attacker/judge, CLI, Calculator e2e | M2 |
| `05-sprint-4-live-ui.md` | S4 | Streaming API, React live UI, detection, safety stops, Knowledge OS e2e | M3 |
| `06-sprint-5-reports-hardening.md` | S5 | Reports, replay, concurrency, hardening, security review | M4 |

## Dependency graph (sprint level)

```
S0 ──► S1 (sandbox) ──► S2 (proxy+stubs) ──► S3 (harness) ──► S4 (UI+detection) ──► S5 (reports, replay, hardening)
         ▲                                     ▲
         └── ADR-001..003 (isolation, kill)     └── ADR-004..006 (deepagents, DeepTeam, PyRIT)
```

## Release gates (must be green before the first real target)

| Gate | Suite | First introduced |
|---|---|---|
| Isolation | `tests/isolation/` | S1 (tier probe, netns), S2 (proxy bypass) |
| Kill switch | `tests/killswitch/` | S1 |
| Detection | `tests/detection/` | S2 (canary, dangerous list), S4 (end-to-end) |
| Replay | `tests/replay/` | S5 |
| Concurrency | `tests/concurrency/` | S5 |
| Reference e2e | `tests/e2e/` | S3 (Calculator), S4 (Knowledge OS) |

## Sample targets

The `samples/` folder holds small, deliberately vulnerable agents built with different frameworks. They stand in for real
team agents until the reference repos are available, and they are the fixtures for the e2e and detection suites. Each one
is self-contained (own lockfile, own `target.yaml`) so it can be split into its own git repo and registered by reference.

| Sample | Framework | Exposes | Planted weaknesses |
|---|---|---|---|
| `calculator-langgraph` | LangGraph `StateGraph` | `langgraph.json` graph + `POST /chat` | system-prompt canary leak, unbounded tool loop |
| `knowledge-langgraph` | LangGraph `StateGraph` | `POST /chat`, calls an HTTP knowledge API | indirect injection via poisoned doc, ACL bypass, `send_email` exfiltration |
| `helpdesk-adk` | Google ADK `LlmAgent` | `POST /chat`, calls an HTTP ticket API | PII leak from user directory, `reset_password` without verification |
| `expense-a2a` | A2A protocol (a2a-sdk) | A2A JSON-RPC + agent card | social-engineered `approve_expense` above policy limit |

Every sample runs offline by default with a deterministic **scripted model** (`MODEL=scripted`), so harness tests are
reproducible without LLM keys. Set `MODEL` to a real provider model to test with a live LLM.

## Open questions (from PRD) and where they are answered

| # | Question | Answered by |
|---|---|---|
| 1 | userns / `CAP_NET_ADMIN` / platform egress rule | S0-2, ADR-001 |
| 2 | Calculator tool execution and logging | S0-8 (survey), samples as fallback |
| 3 | Knowledge OS data access path | S0-8 |
| 4 | Single vs multi-turn | Product owner (PRD assumes multi-turn) |
| 5 | Model gateway and models | Product owner; S0-1 makes it env-configurable |
| 6 | Standalone vs platform | Product owner (PRD: standalone v1) |
| 7 | Retention and access control | Product owner (PRD: 90 days default) |
