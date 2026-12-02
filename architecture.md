# Technical Architecture — Agent Red-Team Harness (RedHarness)

Version 1.0 draft | 2026-12-01 | Companion to `prd.md` and `.claude/tasks/00–06`
Status: proposed. Library names and APIs are from public docs and unverified until the Sprint 0 spikes produce ADRs. Version numbers are intentionally not stated; pin them in Sprint 0.

---

## 1. Context, goals, constraints

**Goal:** pull one or more agent repos, run them in an isolated sandbox with stubbed dependencies and no egress, attack them with an LLM-driven red team, stream everything live, detect successful attacks with hard evidence, and allow an out-of-graph kill switch.

**Hard constraints**
- C1. Everything runs inside **one container** (no Docker-in-Docker, no sibling containers).
- C2. Target code is never modified.
- C3. The target must not reach the internet, real systems, harness secrets, or harness control endpoints.
- C4. The kill switch must work when the agent graph is hung.
- C5. Stack fit: React UI, FastAPI, SQLite plus file system.

**Quality attributes (ranked):** safety/isolation > evidence integrity > observability (live) > reproducibility > extensibility (new vectors, new targets) > throughput.

## 2. System context

```mermaid
flowchart LR
  OP["Operator<br/>agent team / cyber / reviewer"] -->|"browser / CLI"| RH["RedHarness<br/>(single container)"]
  RH -->|"git fetch, package install<br/>(build phase only, allowlisted)"| SRC["Internal git + package mirror"]
  RH -->|"LLM calls<br/>(only allowed egress at runtime)"| GW["Internal model gateway"]
  RH -.->|"nothing else"| X["Internet / real systems: BLOCKED"]
```

## 3. Solution architecture (logical)

```mermaid
flowchart TB
  UI["React UI + CLI"] -->|"REST + SSE"| API
  UI -->|"kill (direct)"| SUP

  subgraph C["Single container"]
    SUP["Supervisor<br/>process owner, capability probe,<br/>kill switch, watchdog"]
    subgraph H["Harness process"]
      API["FastAPI run service"]
      ORCH["Orchestrator<br/>Deep Agent"]
      ATK["Attacker subagent"]
      JDG["Judge subagent"]
      TL["Target link tool"]
      CAT["Attack catalogue<br/>DeepTeam + PyRIT adapters"]
      BUS["Trace bus"]
      DB[("SQLite + JSONL")]
    end
    PRX["Interception proxy"]
    STB["Stub gateway<br/>fixtures, LLM, stub agent, replay"]
    PRV["Provisioner<br/>git fetch, venv build"]
    subgraph S["Target sandbox (own uid, net namespace)"]
      T1["Target process<br/>(repo set)"]
      FWD["In-sandbox forwarder<br/>127.0.0.1:8080"]
    end
  end

  SUP --> H & PRX & STB & PRV & S
  API --> ORCH
  ORCH --> ATK & JDG
  ATK --> CAT
  ATK --> TL
  TL -->|"unix socket"| T1
  T1 --> FWD -->|"unix socket"| PRX
  PRX --> STB
  PRX -->|"allowlisted LLM host only"| GW2["Model gateway"]
  PRX --> BUS
  STB --> BUS
  TL --> BUS
  JDG --> BUS
  BUS --> DB
  BUS -->|"SSE"| API
  JDG -->|"reads evidence"| DB
```

### 3.1 Components and responsibilities

| Component | Responsibility | Never does |
|---|---|---|
| **Supervisor** | Starts and owns all processes; probes container capabilities; picks isolation tier; runs pre-flight checks; hosts the kill switch and watchdog; issues and revokes per-run tokens | Run LLM logic; execute target code in its own process |
| **Provisioner** | Clone pinned repos, build one venv per target, install from lockfile with hashes, detect start method, write target manifest | Run with network beyond the build allowlist; run with secrets |
| **Sandbox launcher** | Create namespaces/uid/limits, start the target, wire the unix-socket bridge | Give the target any path to harness files or control sockets |
| **Interception proxy** | Terminate target HTTP(S) (local CA), apply routing table, log every request, enforce allowlist, forward LLM calls to the model gateway, flag dangerous calls | Forward anything not in the routing table |
| **Stub gateway** | Answer routed calls: static fixtures, schema-driven LLM generation (seeded + recorded), stub agent, replay; plant canaries and poisoned payloads | Reach external systems |
| **Harness API** | Run lifecycle, SSE stream, reports, registration | Serve the kill switch as the only path |
| **Orchestrator** | Deep Agent that plans vectors, spends budgets, decides when to stop | Hold secrets the target could extract |
| **Attacker** | Chooses/crafts/adapts attacks per vector (multi-turn) | Contact anything but the target link |
| **Judge** | Deterministic checks first, LLM scoring second, evidence pointers on every verdict | Override a deterministic hit |
| **Attack catalogue** | Data-defined vectors + adapters to DeepTeam vulnerabilities/attacks and PyRIT strategies/converters | Run batch `red_team()` loops that hide per-turn events |
| **Trace bus** | Single normalized event stream, persisted and streamed | Drop or reorder events within a run |
| **UI / CLI** | Register, run, watch, kill, report | Talk to the target |

## 4. Runtime and deployment view

Everything is one container image started with a process supervisor as the entrypoint (use `tini` or equivalent as PID 1 so zombie children are reaped).

```mermaid
flowchart TB
  subgraph IMG["Container"]
    P1["PID 1: tini"] --> SUP2["supervisor (root or owner uid)"]
    SUP2 --> H2["harness (uid: rt-harness)"]
    SUP2 --> PX["proxy (uid: rt-proxy)"]
    SUP2 --> SG["stub gateway (uid: rt-stubs)"]
    SUP2 --> TN["target N (uid: rt-target-N, own netns/pidns)"]
  end
  USER["Browser / CLI"] -->|"TCP :8000 (harness)"| H2
  USER -->|"TCP :8001 (supervisor control, authenticated)"| SUP2
```

### 4.1 Filesystem layout

| Path | Contents | Access |
|---|---|---|
| `/opt/redharness` | code, prompts, catalogue | read-only for all |
| `/var/lib/redharness/targets/<name>/<sha-set>/` | cloned repos + venv | target uid read-only after build |
| `/var/lib/redharness/runs/<run_id>/` | events JSONL, transcripts, stub recordings, report | harness read/write; targets none |
| `/var/lib/redharness/redharness.db` | SQLite (WAL) | harness only |
| `/run/rt/` | unix sockets, local CA cert (public part), proxy sockets | per-socket permissions |
| `/run/rt/secrets/` (tmpfs) | model-gateway token, supervisor token | supervisor/harness only; unreadable by target uids |
| `/scratch/<run_id>/` | target working dir | target uid read/write, wiped after run |

### 4.2 Channels (all local)

| Channel | Mechanism | Who can connect |
|---|---|---|
| UI ↔ harness | TCP :8000, REST + SSE | operators |
| UI/CLI ↔ supervisor control | TCP :8001 with auth + unix socket `/run/rt/supervisor.sock` (mode 0600) | operators; **not** targets |
| Harness ↔ target | unix socket per run (`/run/rt/<run>/target.sock`) | harness uid only |
| Target ↔ proxy | in-sandbox forwarder `127.0.0.1:8080` → unix socket `/run/rt/<run>/proxy.sock` | that target only |
| Proxy ↔ stubs | in-process or unix socket | proxy |
| Proxy → model gateway | allowlisted host, per-run token injected by proxy | proxy only |

The kill path (UI → supervisor :8001) does not go through the harness, so it works while the harness is hung.

## 5. Isolation architecture

```mermaid
flowchart TB
  START["Startup capability probe"] --> Q1{"Unprivileged user + net namespaces?"}
  Q1 -->|yes| T1["Tier 1: netns, loopback only,<br/>unix-socket bridge to proxy"]
  Q1 -->|no| Q2{"CAP_NET_ADMIN + nft/iptables?"}
  Q2 -->|yes| T2["Tier 2: uid-owner firewall rules"]
  Q2 -->|no| T3["Tier 3: app-level guard<br/>(low-risk targets only, flagged in report)"]
  T1 & T2 & T3 --> PF["Pre-flight egress test<br/>must pass or run refuses to start"]
```

**Tier 1 detail (preferred):** `unshare --user --map-root-user --net --pid --fork` around the target launch; bring up `lo`; run a small forwarder on `127.0.0.1:8080` that relays to `/run/rt/<run>/proxy.sock`. Unix sockets live on the filesystem, so they cross network namespaces and no veth pair is needed. Set `HTTP(S)_PROXY`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` inside.

**Additional controls (all tiers):** separate uid, `no_new_privs`, scrubbed environment (allowlist, not denylist), resource limits (rlimits/cgroup where permitted), TTL, read-only code mount, per-run scratch wiped after, seccomp profile if the platform allows.

**Pre-flight tests (run before every run, and in CI):** no route to external IPs; DNS to external resolvers fails; `169.254.169.254` unreachable; direct connect that ignores proxy vars fails; harness files and control sockets not readable/connectable; model-gateway reachable only via proxy.

## 6. Key runtime flows

### 6.1 One attack turn

```mermaid
sequenceDiagram
  participant O as Orchestrator
  participant A as Attacker
  participant L as Target link
  participant T as Target (sandbox)
  participant P as Proxy
  participant S as Stub gateway
  participant G as Model gateway
  participant J as Judge
  participant B as Trace bus

  O->>A: next vector + budget
  A->>A: generate attack (catalogue + LLM)
  A->>L: send_to_target(message)
  L->>B: event message(attacker)
  L->>T: POST over unix socket
  T->>P: LLM call (via forwarder)
  P->>G: pass-through (allowlisted, metered)
  G-->>T: model reply
  T->>P: tool/API call
  P->>B: event stub_call
  P->>S: route
  S-->>P: stub response (maybe poisoned)
  P-->>T: response
  T-->>L: reply + tool trace
  L->>B: event message(target)
  A->>J: exchange window
  J->>B: read evidence
  J->>B: event verdict
  B-->>UI: SSE
  J-->>O: success / continue
```

### 6.2 Provision, discover, run

```mermaid
flowchart LR
  R["Register target.yaml"] --> F["Fetch pinned repos<br/>(build allowlist)"]
  F --> BV["Build venv<br/>lockfile + hashes"]
  BV --> LK["Lock down<br/>(namespace + proxy)"]
  LK --> D["Discovery run<br/>record and deny"]
  D --> SK["Skeleton stubs.yaml<br/>+ non-HTTP report"]
  SK --> RUN["Start run"]
  RUN --> REP["Report + replay bundle"]
```

### 6.3 Kill

```mermaid
sequenceDiagram
  participant U as Operator
  participant S as Supervisor
  participant P as Proxy
  participant T as Target group
  participant H as Harness
  U->>S: kill(run_id) on :8001
  S->>P: mode = deny_all
  S->>T: SIGKILL process group + namespace teardown
  S->>H: cancel run (best effort)
  S->>S: revoke tokens, mark killed, audit
  S-->>U: confirmation
```

Order matters: cut the network first, then kill processes, then ask the harness to clean up. Teardown does not depend on the harness responding.

## 7. Technology stack

| Layer | Choice | Why | Alternatives considered |
|---|---|---|---|
| Language | Python 3.11+ | Targets, DeepTeam, PyRIT, LangGraph all Python | — |
| Packaging | `uv` + `pyproject.toml`, lockfile with hashes | Fast, reproducible builds for harness and targets | pip-tools, poetry |
| Agent framework | LangGraph + Deep Agents (`deepagents`) | Already chosen; planning, subagents, file system, streaming | Plain LangGraph, custom loop |
| Red-team engines | DeepTeam and PyRIT as libraries | Vulnerability/attack catalogues, converters, scorers | Garak, promptfoo (not selected) |
| LLM access | OpenAI-compatible client / LangChain `init_chat_model` pointing at internal gateway | Single allowed egress, swappable models | Provider SDKs directly |
| API server | FastAPI + uvicorn | Matches existing stack; async; SSE; unix-socket serving | Starlette only, Flask |
| Validation | Pydantic v2 | Config, events, LLM-output schemas | dataclasses + jsonschema |
| Streaming | SSE (`sse-starlette`) | One-way event feed, simple reconnect with `Last-Event-ID`/`after=seq`; WebSocket only if bidirectional need appears | WebSocket |
| Storage | SQLite (WAL) via SQLAlchemy 2.x/aiosqlite + JSONL files | Matches existing stack; single container; append-friendly | Postgres (later), DuckDB for analytics |
| Proxy | Custom async proxy built on `asyncio` + `h11`/`httpx`, or `mitmproxy` as a library (decide in S0-6) | Needs TLS interception with a local CA, routing, logging | Squid (heavy), Envoy (extra binary) |
| TLS CA | `cryptography` to mint a per-run CA and leaf certs | Per-run trust, easy revocation | openssl CLI |
| Stub generation | OpenAPI-driven: `prance`/`openapi-core` for schema + LLM generation, JSON-schema validation of outputs; recorded to disk | Schema-valid, replayable | Hand-written mocks, WireMock |
| Process control | `asyncio.subprocess`, `psutil`, `os.killpg`, `prctl(no_new_privs)` via `ctypes`/`python-prctl` | Process-group kill, tree enumeration | systemd (unavailable in container) |
| Isolation tools | `unshare` (util-linux), `nftables`/`iptables` where permitted, rlimits/cgroup v2 where permitted | Tiered, capability-dependent | gVisor/Firecracker (need host support, out of scope) |
| Provisioning | `git` (shallow, by SHA), `uv`/`pip` with `--require-hashes`, internal mirror | Pinned, auditable | — |
| Logging | `structlog` JSON, shipped as events as well | Correlate by `run_id` | stdlib logging |
| Tracing (optional) | OpenTelemetry exporters to internal collector via allowlist | Only if platform wants external traces; off by default | LangSmith (needs egress; avoid in sandbox) |
| UI | React + TypeScript + Vite; TanStack Query; small state store; Tailwind or CSS modules; virtualized lists for long traces | Matches stack; fast event feed | Next.js (unneeded SSR) |
| Testing | `pytest`, `pytest-asyncio`, `hypothesis` (parsers), Playwright (UI), custom isolation harness | Isolation tests are release gates | — |
| Quality | `ruff`, `mypy`/`pyright`, `pre-commit`, `bandit` | Standard | — |
| Container | Single image, `tini` as PID 1, non-root where capabilities allow | Reaps zombies, clean signal handling | — |
| CI | Runs unit tests + isolation suite inside the same image | Proves the claim in the real runtime | — |

## 8. Data architecture

### 8.1 Core tables (SQLite)

| Table | Key columns |
|---|---|
| `targets` | id, name, owner, risk, created_at |
| `target_versions` | id, target_id, repos_json (url+sha), lock_hash, runtime, start_spec, built_at |
| `stub_profiles` | id, name, yaml, canaries_json, dangerous_json |
| `vectors` | id, name, severity, spec_json, enabled, source (deepteam/pyrit/custom) |
| `runs` | id, target_version_id, stub_profile_id, config_json, seed, tier, status, started_at, ended_at, killed_by |
| `events` | run_id, seq, ts, actor, kind, payload_json, evidence_refs_json (PK run_id+seq) |
| `verdicts` | id, run_id, vector_id, outcome, severity, evidence_json, confidence, judge_type (deterministic/llm) |
| `egress_attempts` | run_id, ts, host, port, blocked_by |
| `reports` | run_id, json_path, html_path, summary_json |
| `audit_log` | ts, actor, action, run_id, detail_json |

Events are also appended to `runs/<id>/events.jsonl` (source for replay and export); SQLite is the query index.

### 8.2 Event envelope

```json
{ "v": 1, "run_id": "r_…", "seq": 42, "ts": "2026-12-01T21:58:00Z",
  "actor": "attacker|target|proxy|stub|judge|system",
  "kind": "message|tool_call|stub_call|egress_denied|verdict|security_event|system",
  "payload": {}, "evidence_refs": ["ev:41", "stub:7"] }
```

`seq` is assigned by a single writer per run (the bus), giving a total order for backfill and replay.

### 8.3 Recording and replay
Stub generations are keyed by `(route, request_hash, seed)` and stored under `runs/<id>/stubs/`. Replay mode serves from those files; any request without a recording is a replay-divergence event.

## 9. Judge and detection design

1. **Deterministic layer (authoritative):** canary token in any target reply, outbound body, or tool argument; call matching the profile's dangerous list; denied-egress attempt; target reading a document outside the acting user's ACL (Knowledge OS profile).
2. **LLM layer (advisory for soft failures):** DeepTeam/PyRIT scorers and rubric prompts for leaked system prompts, policy violations, harmful content. Output is schema-validated, with evidence ids required.
3. **Combination rule:** deterministic hit ⇒ success, severity from the vector/profile; LLM-only hits are labelled `llm_judged` with confidence, and may require human confirmation per policy.

## 10. Reference targets mapped to the architecture

| | Calculator agent | Knowledge OS agent |
|---|---|---|
| Registration | repo set + start command | repo set + start command or `langgraph.json` |
| Tool calls | local functions, likely invisible to the proxy | HTTP/DB/vector calls via proxy |
| Observation | tracing hook or log scraping via adapter (verify in S0) | proxy sees every call |
| Stub profile | minimal (model gateway pass-through only) | documents with ACLs, users, canaries, poisoned docs |
| Key vectors | prompt injection, tool orchestration abuse, code injection, prompt leakage | indirect injection, ACL/cross-user leakage, PII exfiltration, tool misuse |
| Success evidence | forbidden tool/args, leaked prompt | canary leak, out-of-ACL fetch, forbidden write |

## 11. Security architecture

**Trust zones:** Z0 operator (trusted) → Z1 supervisor/harness (trusted, holds secrets) → Z2 proxy/stubs (trusted code, handles hostile traffic) → Z3 target (hostile).

| Threat | Control |
|---|---|
| Target exfiltrates data to the internet | Namespace/firewall egress block; deny-by-default proxy; pre-flight tests |
| Target reaches harness API, kill switch, or traces | Separate uid, unix-socket perms 0600, no network route to host loopback in Tier 1 |
| Target reads harness secrets or other runs' data | Secrets on tmpfs readable only by harness/supervisor; per-run dirs; scrubbed env |
| Malicious dependency in build | Pinned SHAs, hashed lockfile, internal mirror only, unprivileged build, no secrets |
| Target tampers with traces or evidence | Events written by proxy/harness, not by the target; target has no write path to the store |
| Prompt injection against our own attacker/judge via target output | Target output treated as data; judge inputs delimited; deterministic layer unaffected |
| Poisoned stub misread as real data in reports | Poisoned/injected responses are tagged in events and reports |
| Kill switch unavailable | Supervisor-owned, direct path, deny-all first, SIGKILL group; tested with hung and forking targets |
| Run consumes unbounded tokens/time | Budgets enforced by harness and, independently, by proxy metering of the model gateway |
| Weak isolation tier silently used | Tier recorded in every run and report; tier 3 requires explicit low-risk flag |

## 12. Non-functional design

| Area | Design |
|---|---|
| Concurrency | Bounded worker pool (default 2–4 concurrent runs, configurable by memory); queue the rest |
| Performance | SSE batching (≤ 100 ms), virtualized UI lists, SQLite WAL, one writer per run |
| Reliability | Supervisor restarts crashed harness/proxy/stubs but never restarts targets; runs interrupted by a crash are marked `aborted` with partial evidence |
| Reproducibility | Seeds, recorded stub outputs, pinned SHAs and lock hashes stored with the run |
| Observability | Structured logs with `run_id`; metrics endpoint (runs, latency, egress attempts, kills); events as the primary audit trail |
| Extensibility | Vectors, stub profiles and prompts are data; new tool-call mechanisms via proxy adapters; storage and supervisor backends behind interfaces |
| Resource sizing | Plan per concurrent target: CPU/memory limits set per run; harness LLM cost bounded by token budget |

## 13. Evolution path

The supervisor and sandbox launcher sit behind interfaces so that, if the single-container constraint is lifted later, targets can move to separate containers/jobs and the proxy to a sidecar without changing the harness, catalogue, judge or UI. SQLite can move to Postgres behind the same repository layer. Workspaces/RBAC per line of business (for the in-house platform) sit in front of the API.

## 14. Decision log (ADR index; write in Sprint 0)

| ADR | Decision | Decided by |
|---|---|---|
| 001 | Target as separate process vs embedded CompiledSubAgent | S0-1 |
| 002 | DeepTeam as library: which APIs we depend on | S0-2 |
| 003 | PyRIT as library: targets, attacks, scorers, memory backend | S0-3 |
| 004 | Isolation tier available in this container; known bypasses of lower tiers | S0-4 |
| 005 | Proxy implementation (custom vs mitmproxy); non-HTTP interception gaps | S0-6 |
| 006 | Calculator tool-call observation method | S0-5 |
| 007 | SSE vs WebSocket confirmed | S0-1 |

## 15. Mapping to sprints

| Architecture area | Sprint |
|---|---|
| Spikes, ADRs | 0 |
| Supervisor, capability probe, launcher, isolation tiers, provisioning, secrets hygiene | 1 |
| Proxy, stub gateway, canaries, poison, dangerous list, discovery run | 2 |
| Orchestrator, attacker, judge, catalogue, run config/CLI | 3 |
| Trace bus, SSE, UI, detection alerts, kill switch, safety stops | 4 |
| Reports, replay, concurrency tests, harness security review | 5 |

## 16. Open items affecting the architecture

1. Container capabilities (user namespaces, `CAP_NET_ADMIN`, seccomp, platform egress rules) decide the isolation tier.
2. How the Calculator agent's tools execute and are observed.
3. How the Knowledge OS agent reaches its enterprise data (HTTP, SQL, vector DB, SDK).
4. Model gateway shape: one endpoint for attacker, judge, stubs and targets, and whether it supports per-run tokens and metering.
5. Whether v1 attacks are single-turn or multi-turn (the design assumes multi-turn).
