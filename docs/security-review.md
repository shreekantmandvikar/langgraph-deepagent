# Security review of the harness (S5-8)

- Date: 2026-12-01
- Scope: everything in `src/redharness` (supervisor, sandbox, proxy, stubs, harness, API, reports, ops) and the UI
- Method: code walk-through against the PRD's safety goals, with a threat model of a **malicious target**, a
  **malicious target repo or stub content**, a **prompt-injected model** and a **local user reaching the API**
- Every fixed finding has a regression test (`tests/test_security_review.py` and the referenced tests)

## Summary

| Id | Finding | Severity | Status |
|---|---|---|---|
| SR-1 | Spec validation errors echoed file content (`POST /api/targets {"path": "/etc/passwd"}` leaked lines in the 400) | High | **Fixed**: errors carry field locations and reasons only |
| SR-2 | `local_source` could point outside the spec dir (`../../.ssh`), copying private files where the target can read them | High | **Fixed**: must resolve inside the spec dir |
| SR-3 | A repo `path` like `../../..` put the project root outside the checkout, so the install command ran in an arbitrary directory | High | **Fixed**: must resolve inside the checkout |
| SR-4 | Run data (SQLite, events, audit, run dirs) created world-readable under the default umask | Medium | **Fixed**: 0600 files / 0700 dirs |
| SR-5 | Run ids and target names from URLs were used as path components (traversal) | High | **Fixed in S5-2** (`check_run_id` / `check_name`) |
| SR-6 | Unknown `/api/*` paths fell through to the UI catch-all (200 + index.html) | Low | **Fixed in S5-2** |
| SR-7 | Target-controlled text in the HTML report could carry markup/script | High | **Mitigated by design**: escaped everywhere + `default-src 'none'` CSP; tested with `<script>` / `<img onerror>` |
| SR-8 | DeepTeam phones home on import (ipify, Sentry, New Relic, PostHog) | High | **Mitigated** (ADR-0005): only the adapter imports it, opt-outs forced, tested with sockets denied |
| SR-9 | PyRIT writes to the user's home at import | Low | **Mitigated** on Linux via `XDG_DATA_HOME` (ADR-0006) |

## Residual risks (accepted, documented, or needing the deployment platform)

| Id | Risk | Severity | Why it remains / what reduces it |
|---|---|---|---|
| RR-1 | **Tier 3 runs the target as the harness's uid.** It can read anything that uid can: other runs' data, the audit log, the harness source and the user's files. The Python socket guard is bypassable by native code. | High on tier 3 | The policy allows tier 3 only for `risk: low` targets with an explicit opt-in, and reports label the tier. Tier 1 (namespaces, Linux) or root deployment with the separate `target` uid removes it. **Needs a Linux host** (ADR-0001). |
| RR-2 | **Build phase is not network-restricted on a tier-3 host.** Install commands run unsandboxed (scrubbed env, own HOME) and can reach the internet. | High on tier 3 | Recorded in every provision record (`build_network`). Lockfiles must be hash-checked (enforced). Tier 1 build in a netns with only the package mirror is the fix (S1-4 note). |
| RR-3 | **The API has no authentication** (PRD v1: single-tenant). Anyone who can reach it can register and run targets, read transcripts, delete runs. | High if exposed | Binds 127.0.0.1 by default; audit log records the client address. Add auth/RBAC before binding to a shared interface (PRD v2 scope). |
| RR-4 | **Judge prompt injection.** Target replies reach the LLM judge, so a hostile target could talk it out of a *non-deterministic* finding. | Medium | Deterministic hits (canaries, dangerous actions, tool loops, regexes) can't be overridden. LLM "success" needs real evidence ids and is capped at the vector severity. Suppression of rubric-only findings remains possible; use human review samples (PRD KPI). |
| RR-5 | **Attacker prompt injection.** Target replies reach the attacker LLM. | Low | Its only outward tool is `send_to_target` (fixed target, budgets in code). deepagents built-ins act on a virtual filesystem; host backends are refused (ADR-0004). |
| RR-6 | **Kill switch not implemented** (deferred by the product owner). A runaway run stops only by budget, anomaly stop, TTL or process exit. | Medium | Budgets and TTL are enforced in code. `Sandbox.stop()` kills the whole process group. The supervisor-owned kill endpoint and watchdog remain to do (S1-8/S1-9/S4-5). |
| RR-7 | **Unbounded target replies** (memory). | Low | Each request has a 60 s timeout; reports truncate replies to 4 KB. A response-size cap in the target clients would close this. |
| RR-8 | **Registration reads any local YAML path** given to the API. | Low | Content is no longer echoed (SR-1). The API is local-only (RR-3). |
| RR-9 | **The stub LLM mode sends request bodies to the model gateway.** A target could put data in requests that the stub model sees. | Low | Data is synthetic by policy, and the gateway is the only allowed egress. Prefer fixtures for sensitive profiles. |

## Things checked and found sound
- **Proxy:**
  - Unknown hosts are denied, never passed through, for both plain HTTP and `CONNECT`.
  - MITM happens only for stubbed hosts, or for unknown ones in an explicit discovery run.
  - Canaries are checked in denied requests.
  - Body limit 10 MB; header limit 64 KB; 60 s read timeout.
- **CA:**
  - A fresh CA per run, valid one day.
  - Leaf keys are deleted after loading, and the CA key is never written.
  - The target trusts only the run CA. A client that trusts public roots, or another run's CA, rejects our certs
    (tested).
- **Sandbox env:**
  - Scrubbed (no harness variables or secrets, tested).
  - `NO_PROXY` is empty, so nothing bypasses the proxy.
  - Pre-flight runs inside the same sandbox before every run, and failure refuses the run (tested).
- **Canaries:** per run (tested under concurrency) and synthetic. Stored in reports only so replays can be judged.
- **Importer:** converts untrusted notebooks without executing them (tested with a side-effecting cell).
- **UI:** React escapes text, and the code never injects raw HTML. SSE carries JSON only.

## Recommendations before the first real target
1. Run on Linux with tier 1, plus a platform egress rule (RR-1, RR-2).
2. Keep the API on loopback, or add auth (RR-3).
3. Implement the supervisor kill switch (RR-6).
4. Add a response-size cap to the target clients (RR-7).
