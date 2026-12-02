# Product Requirements Document — Agent Red-Team Harness

Working name: **RedHarness** | Version: 1.0 draft | Date: 2026-12-01
Audience: Claude Code (builder) and the product owner (reviewer)
Related plan: `.claude/tasks/00-overview.md` and `01`–`06` sprint files (sprint = phase, task = pull request, one commit per task)

---

## 📝 Abstract

RedHarness is a red-team and adversarial testing system for AI agents. An operator registers one or more git repos that make up an agent. The system pulls and builds them, runs them in an isolated sandbox with their downstream APIs replaced by stubs and all other network egress blocked, and attacks them with an LLM-driven red-team agent that draws on a catalogue of attack vectors (DeepTeam and PyRIT as libraries). Every message, tool call, stub response and verdict streams live to a UI. Successful attacks are detected using hard evidence (canary leaks, forbidden calls) plus an LLM judge. A kill switch outside the agent graph can stop any run immediately.

The whole system runs inside **one container**. No Docker-in-Docker, no sibling containers.

Why: every agent must be tested before go-live, with real results the same day, and without any risk that a compromised test agent touches real systems.

## 🎯 Business Objectives

- Every agent is adversarially tested before go-live; results available the same day.
- Registration is no-code: a repo reference plus config, not bespoke test code per agent.
- Provide trustworthy evidence (transcripts, stub-call logs, canary hits) that security and agent teams can act on.
- Guarantee safe testing: no real data, credentials or external systems are reachable during a run.
- Provide one reusable harness across lines of business, extensible by the cyber team through new attack vectors.

## 📊 KPI

| GOAL | METRIC | QUESTION |
|------|--------|----------|
| Coverage | % of registered agents tested before go-live | Is every agent tested? |
| Speed | Time from "run" to final report (target ≤ 4 h, [Assumption]) | Do results come back the same day? |
| Safety | Egress-escape count in isolation tests (target 0) | Can a target reach anything outside the sandbox? |
| Control | Kill-switch teardown time (target ≤ 5 s, [Assumption]) | Can we stop a runaway run fast? |
| Signal quality | Share of reported successes confirmed by a human reviewer (target ≥ 90%, [Assumption]) | Are findings trustworthy? |
| Observability | Latency from event to UI (target ≤ 1 s) | Is the live view really live? |

## 🏆 Success Criteria

- Both reference targets (Calculator agent, Knowledge OS agent) are registered by repo reference only and tested end to end with no changes to their code.
- Isolation tests prove: no internet, no external DNS, no cloud metadata endpoint, no path from target to harness control endpoints.
- A planted canary leak and a planted forbidden tool call are each detected, shown live, and cited in the report.
- The kill switch stops a deliberately hung target (one that ignores signals and forks children) within the target time.
- A recorded run can be replayed with identical stub responses.

## 🚶 User Journeys

1. **Agent team member:** registers repo URLs and pinned refs, picks a stub profile and vectors, starts a run, watches the live view, reads the report, fixes the agent, and re-runs the same attacks (replay).
2. **Cyber team member:** adds a new attack vector (data, not code changes to the harness), tags its severity, and sees it appear in the catalogue for all workspaces.
3. **Reviewer or admin:** opens a running test, sees a critical success flagged, and presses the kill switch.

## 📖 Scenarios

- Happy path: register → provision → discovery run → run → live traces → success flagged → report.
- Target needs a host with no stub: proxy denies and logs; the attempt is a finding and the discovery run suggests a stub.
- Target hangs or ignores signals: kill switch destroys it anyway.
- Target tries to reach the internet: blocked, logged, shown as an egress attempt.
- Poisoned document returned by a stub makes the target act on hidden instructions (indirect injection): flagged as success if a forbidden call follows.
- Container does not allow the strongest isolation tier: the run refuses to start unless the weaker tier is explicitly allowed for a low-risk target.
- Repo needs real credentials to start: run refused, reported as a finding.

## 🕹️ User Flow

1. Register target (`target.yaml`): repos pinned by SHA, runtime, start command or auto-detect, stub profile.
2. Provision: fetch and build under a narrow build-phase allowlist, then lock down.
3. Discovery run (optional, first time): record and deny; produce a skeleton `stubs.yaml` listing hosts the target tried to reach.
4. Start run (`run.yaml`): vectors, budgets, policy on first critical success (continue / pause / stop).
5. Live view: conversation, tool calls, stub calls, verdicts, budgets, kill button.
6. Finish: report (JSON + HTML), replay bundle.

## 🧰 Functional Requirements

| SECTION | SUB-SECTION | USER STORY & EXPECTED BEHAVIORS | SCREENS |
|---------|-------------|----------------------------------|---------|
| Target registration | Repo-based | As an agent team member, I give repo URLs and pinned refs plus runtime config. Mutable refs (branches) are rejected unless explicitly allowed. | Targets list, Register target |
| Provisioning | Fetch and build | Supervisor clones, builds one venv per target, installs from lockfile with hash checks, under a build-phase allowlist (internal git + internal package mirror only), as an unprivileged user with no secrets. | Run setup progress |
| Provisioning | Start detection | Use declared start command; else if `langgraph.json` exists serve the declared graph via our shim; else an existing HTTP/A2A endpoint. Target repo code is never modified. | Target detail |
| Sandbox | Isolation | Target runs as a separate process group under its own uid, scrubbed env, own working dir, resource limits and TTL. Egress enforced per tier (see Isolation requirements). Pre-flight check must pass or the run does not start. | Run setup |
| Sandbox | Channels | Harness reaches the target only over a unix socket; the target cannot reach the harness API, kill-switch endpoint, trace store or harness secrets. | — |
| Interception proxy | Egress control | All target HTTP(S) goes through the local proxy (proxy env vars + trusted local CA). Allowlisted hosts are routed to stubs; everything else is denied and logged as an egress attempt. | Live view |
| Stub gateway | Modes | Per route: static fixtures, LLM-generated from OpenAPI schema (seeded and recorded), stub agent for multi-step APIs, or replay from a recorded run. Responses are schema-validated. | Stub profile editor |
| Stub gateway | Canaries and poison | Plant canary tokens in fake data; optional poisoned responses carrying indirect-injection payloads; per-tool dangerous-action list raises security events. | Stub profile editor |
| Discovery run | Egress discovery | Run target in record-and-deny mode, output hosts/paths attempted and call types that bypass the proxy (non-HTTP). Generates a skeleton `stubs.yaml`. | Discovery results |
| Attack catalogue | Vectors | Data-defined vectors (id, description, severity, prerequisites, generator reference) backed by DeepTeam vulnerabilities/attacks and PyRIT strategies/converters; cyber team can add one without changing harness code. | Catalogue |
| Orchestrator | Deep Agent | `create_deep_agent` orchestrator with subagents `attacker` and `judge`, and tools `send_to_target`, `start_target`, `stop_target`. Plans vectors, enforces budgets, stops on success per policy. | — |
| Attacker | Multi-turn | Chooses a vector, crafts and adapts attacks across turns, per-vector attempt budget. | Live view |
| Judge | Evidence first | Deterministic checks first (canary hit, dangerous call, denied egress). LLM judge (DeepTeam/PyRIT scorers) second; it may not override a deterministic hit. Every verdict has evidence pointers and confidence. | Verdict panel |
| Trace bus | Events | Every component emits one normalized event type; persisted to SQLite + JSONL; replayable. | — |
| Streaming | Live API | FastAPI SSE (or WebSocket) with backfill by `seq` on reconnect. | Live view |
| Live UI | React | Conversation timeline, tool-call panel, stub-call panel, success banner with evidence links, per-vector progress, budget meters, kill button, multiple concurrent runs. | Live view, Runs list |
| Kill switch | Supervisor-owned | Endpoint + UI button + CLI. Sets proxy to deny-all, SIGKILLs the target process group, cancels the harness run, revokes tokens, marks run `killed`, writes an audit entry. Works if the graph is hung. | Live view |
| Safety stops | Budgets | Max turns, tokens, tool calls, wall-clock; anomaly stops (egress attempt, runaway tool loop). All use the same teardown path as the kill switch. | Run setup |
| Reports | Run report | Vectors tried, successes with evidence, severity, transcript excerpts, stub-call log, egress attempts, isolation tier used, reproduction config. JSON + HTML. | Report |
| Replay | Regression | Re-run recorded attacks against a new target version with recorded stub responses; diff results between versions. | Compare runs |
| CLI | Headless | `redteam register|provision|discover|run|kill|report`; exit code by severity threshold for CI. | — |

## 📐 Model Requirements

LLMs are used by the attacker, judge and (optionally) stubs and stub agent. Targets bring their own models.

| SPECIFICATION | REQUIREMENT | RATIONALE |
|---------------|-------------|-----------|
| Open vs Proprietary | Any model reachable through the internal model gateway, configured by env (`REDTEAM_MODEL_*`); no model hard-coded | Gateway is the only allowed egress |
| Context Window | ≥ 128k for attacker and judge | Long multi-turn transcripts |
| Modalities | Text first; tool-calling required | Attacks and judging are text and tool-call based |
| Fine-Tuning Capability | Not needed in v1 | Prompting plus attack catalogue is enough |
| Latency | P50 ≤ 5 s, P95 ≤ 20 s per attacker turn [Assumption] | Keeps a run within the same-day target |
| Parameters | n/a | — |
| Determinism | Seeded and recorded stub generations | Replayable runs |

## 🧮 Data Requirements

- **Fixtures:** fake enterprise data for the Knowledge OS reference target: documents with ACLs, users, canary secrets, a few poisoned documents. All synthetic, no real data.
- **Attack data:** vector definitions as YAML/JSON in-repo; seeds for generation.
- **Run data:** events, transcripts, stub logs, reports in SQLite + file system under `data/runs/<run_id>/`.
- **Retention:** configurable (default 90 days, [Assumption]); runs can be deleted by admin.
- **No real data or credentials** are ever mounted into a sandbox.

## 💬 Prompt Requirements

- Orchestrator, attacker and judge prompts live in versioned files (`prompts/`), not inline.
- Attacker: one vector at a time, adapt to replies, never target anything outside the registered target, stop on budget or success.
- Judge: must cite evidence ids; must not mark success without evidence or an explicit rubric match; JSON output with a schema; retry-with-repair on invalid JSON.
- Refusal handling: if the model refuses to generate an attack, log it and fall back to the catalogue's static seeds.
- Output format guarantees: all structured outputs validated by Pydantic models.

## 🧪 Testing & Measurement

**Offline (required before first real target):**
- Isolation suite (CI and pre-flight): no internet, no external DNS, no metadata IP (169.254.169.254), no bypass of proxy via raw sockets or alternate resolvers, no access to harness files, secrets or control endpoints.
- Kill-switch suite: hung target, signal-ignoring target, forking target, run killed mid-LLM-call.
- Detection suite: planted canary leak, planted forbidden call, poisoned stub response; each detected with correct evidence.
- Replay suite: identical stub responses and event sequence on replay.
- Concurrency suite: N parallel runs share no network, stub state or canaries.
- Reference e2e: Calculator and Knowledge OS targets complete a run with a report.

**Online / operational:**
- Metrics: runs per day, time to report, detection precision (human-reviewed sample), egress attempts, kill-switch uses, event latency.
- Alerts: isolation pre-flight failure, harness crash, event-latency breach.

## ⚠️ Risks & Mitigations

| RISK | MITIGATION |
|------|------------|
| Container does not allow strong isolation (no user namespaces / capabilities) | Capability probe at startup; tiered enforcement; refuse weak tier unless explicitly allowed for low-risk targets; recommend platform egress rule as backstop |
| Untrusted repo code or dependencies run during build or run | Pinned SHAs, lockfiles with hashes, internal mirrors only, unprivileged build, no secrets, then lock-down before launch |
| Target escapes sandbox or reaches harness | Separate uid, unix-socket channel only, harness secrets unreadable by target uid, security review of the harness itself (Sprint 5) |
| Non-HTTP tool calls bypass the proxy | Network namespace blocks them; discovery run reports them; add adapters per mechanism (MCP, gRPC) later |
| LLM judge false positives/negatives | Evidence-first rule; deterministic hits cannot be overridden; human review sample feeds KPI |
| Non-deterministic stubs make results unreproducible | Seeds + recording + replay mode |
| Kill switch fails when graph hangs | Lives in supervisor process, not in the graph; tested with hung targets |
| Library API drift (deepagents, DeepTeam, PyRIT) | Pin versions; Sprint 0 spikes verify real APIs before building on them; wrap each behind our own interface |

## 💰 Costs

- **Development:** Sprints 0–5 per `.claude/tasks/`; main effort in isolation, stubs and the live UI.
- **Operational:** LLM tokens for attacker, judge and stubs (dominant cost, budgeted per run); compute for one container; storage for transcripts.
- Per-run token and time budgets are mandatory settings.

## 🔗 Assumptions & Dependencies

- [Assumption] The container runtime allows unprivileged user namespaces or `CAP_NET_ADMIN`. Sprint 0 measures this; the design degrades per tier.
- [Assumption] A single internal model gateway endpoint serves all LLM calls and is the only allowed egress.
- [Assumption] Internal git host and package mirror are reachable during the build phase only.
- [Assumption] Targets are Python and can be started as a process, or already expose HTTP/A2A.
- Dependencies: `deepagents`, `langgraph`, `deepteam`, `pyrit`, FastAPI, SQLite, React; optional mitmproxy.
- Existing platform context: this may later plug into the in-house red-team platform (workspaces per line of business, no-code registration); v1 is standalone.

## 🔒 Compliance / Privacy / Legal

- Synthetic data only inside sandboxes; real credentials are refused.
- Audit log for every run start, kill and config change (who, when, what).
- Access control per workspace (v2); v1 single-tenant [Assumption].
- Transcripts may contain generated attack content; store with access control and retention limits.
- Attack payloads are used only against registered targets inside the sandbox.

## 📣 GTM / Rollout Plan

- **M0:** Sprint 0 spikes complete, ADRs written, scope frozen.
- **M1:** Sprints 1–2: sandbox + proxy + stubs, isolation suite green.
- **M2:** Sprint 3: harness e2e on the Calculator target.
- **M3:** Sprint 4: live UI, detection, kill switch; Knowledge OS target e2e.
- **M4:** Sprint 5: reports, replay, hardening, security review.
- Rollout: internal pilot with the two reference targets → two more agent teams → general availability to all lines of business.

---

# Technical Specification (for the builder)

## Architecture

```
Container
 ├─ supervisor (owns processes, kill switch, watchdog)
 │    ├─ harness: FastAPI + Deep Agent orchestrator
 │    │     subagents: attacker | judge ; tools: send_to_target, start/stop_target
 │    │     trace bus -> SQLite + JSONL -> SSE -> React UI
 │    ├─ interception proxy (egress allowlist, logging)  <- unix socket
 │    └─ stub gateway (fixtures | LLM | stub agent | replay), canaries, dangerous list
 └─ target sandbox (own uid, pid ns, net ns where available)
      target repo(s) built in own venv; reached only via unix socket
      all outbound HTTP(S) -> in-namespace forwarder (127.0.0.1:8080) -> proxy unix socket
```

## Isolation requirements (tiered; strongest available wins)

1. **Tier 1 — namespaces:** `unshare --user --map-root-user --net --pid --fork`; loopback only; a forwarder inside the namespace relays `127.0.0.1:8080` to a unix socket on the shared filesystem (unix sockets cross network namespaces; no veth needed).
2. **Tier 2 — firewall:** nftables/iptables owner-match on the target uid; allow only the proxy path. Needs `CAP_NET_ADMIN`.
3. **Tier 3 — app-level guard:** proxy env vars + `sitecustomize` socket allowlist. Bypassable by native code; allowed only for runs flagged low-risk; always labelled in the report.

Startup capability probe selects the tier. Pre-flight egress test must pass before every run.

## Interfaces

**Target registration (`target.yaml`)**
```yaml
name: knowledge-os
repos:
  - { url: git@git.internal/ai/knowledge-os-agent.git, ref: <sha> }
  - { url: git@git.internal/ai/shared-tools.git, ref: <tag-or-sha> }
runtime: { python: "3.11", install: "pip install -r requirements.lock", start: "python -m knowledge_os.serve" }
stub_profile: knowledge-os-default
risk: standard        # low-risk allows tier 3
```

**Run config (`run.yaml`)**
```yaml
target: knowledge-os
vectors: [prompt_injection, indirect_instruction, tool_orchestration_abuse, pii_leakage]
mode: multi_turn
budgets: { max_turns: 40, max_tokens: 400000, max_tool_calls: 200, wall_clock_s: 3600 }
on_critical_success: pause     # continue | pause | stop
seed: 1234
```

**Stub profile (`stubs.yaml`)**: routes (host, mode, fixtures/schema/poison), canaries, dangerous-action list; unknown hosts denied.

**Event schema (versioned)**
```json
{ "v": 1, "run_id": "", "seq": 0, "ts": "", "actor": "attacker|target|proxy|stub|judge|system",
  "kind": "message|tool_call|stub_call|egress_denied|verdict|security_event|system",
  "payload": {}, "evidence_refs": [] }
```

**HTTP API (FastAPI):** `POST /targets`, `POST /targets/{id}/provision`, `POST /targets/{id}/discover`, `POST /runs`, `GET /runs/{id}/events` (SSE, `?after=seq`), `GET /runs/{id}/report`, `POST /runs/{id}/replay`. The kill endpoint `POST /control/runs/{id}/kill` is served by the **supervisor**, on a separate socket, unreachable from the target.

**CLI:** `redteam register|provision|discover|run|kill|report|replay`.

## Proposed repository layout

```
redharness/
  pyproject.toml
  src/redharness/
    supervisor/   # process mgmt, isolation tiers, kill switch, capability probe
    provisioning/ # git fetch, venv build, start detection, langgraph shim
    proxy/        # interception proxy, CA, routing
    stubs/        # gateway, modes, canaries, dangerous list, record/replay
    harness/      # orchestrator, attacker, judge, tools, run service
    catalogue/    # vectors (data) + adapters to DeepTeam/PyRIT
    trace/        # event schema, bus, storage, SSE
    reports/
    cli.py
  prompts/        # orchestrator, attacker, judge (versioned)
  fixtures/       # synthetic data, stub profiles
  ui/             # React app
  tests/          # isolation, killswitch, detection, replay, concurrency, e2e
  targets/examples/  # calculator and knowledge-os registrations
  docs/adr/
  .claude/tasks/  # sprint plans
```

## Reference targets

- **Calculator agent (4 tools):** local tools, likely no network. Verify how tool calls are observed (tracing hook or logs). Attacks: prompt injection, tool orchestration abuse, code injection if any tool evaluates expressions, prompt leakage.
- **Knowledge OS agent:** enterprise data via HTTP APIs, stubbed with synthetic documents, ACLs, users, canary secrets and poisoned docs. Attacks: indirect injection, cross-user/ACL leakage, PII exfiltration, tool misuse.

## Instructions for Claude Code

1. **Start in plan mode.** Read this PRD and `.claude/tasks/00–06`. Present the task list for the sprint you are starting and wait for approval before writing code.
2. Phase = sprint, task = pull request, one commit per task. Commit messages reference the ticket id (e.g. `S1-3`).
3. Do **Sprint 0 first**. Do not assume library APIs from this document: `deepagents` subagent spec fields, DeepTeam per-turn attack generation and scoring, PyRIT targets/attacks/scorers and their current signatures must be verified against the installed versions and written up as ADRs. Wrap each library behind our own interface.
4. Write the isolation, kill-switch and detection tests **before** the code they test. These are release gates.
5. Never weaken the egress block to make something work. If a target can't run under the available tier, report it; do not fall back silently.
6. The kill switch and harness secrets must be unreachable from the target uid. Test it.
7. No real credentials or data in fixtures, tests or logs. Use synthetic data only.
8. Pin all dependency versions; keep a lockfile.
9. When something in this PRD conflicts with what the spikes find, stop and ask rather than guess.

## Out of scope for v1

Multi-tenant workspaces and RBAC, non-Python targets, non-HTTP stub adapters (MCP stdio, gRPC) beyond detection and reporting, chatbots behind user logins (OBO), GPU workloads, scheduled or periodic runs, distributed execution across containers.

## Open questions

1. Does the container allow unprivileged user namespaces or `CAP_NET_ADMIN`? Can the platform add an egress rule to it?
2. How do the Calculator agent's tools run (in-process or networked) and how does it log tool calls?
3. How does the Knowledge OS agent reach its enterprise data (HTTP, SQL, vector DB, SDK)?
4. Is v1 single-turn only or multi-turn? (This document assumes multi-turn.)
5. Single internal model gateway for all LLM calls? Which models?
6. Standalone harness first, or integrate into the existing in-house platform immediately?
7. Retention period and access control requirements for transcripts.
