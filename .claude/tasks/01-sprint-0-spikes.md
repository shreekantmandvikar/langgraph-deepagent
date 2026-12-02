# Sprint 0 — Spikes, ADRs, scaffold, sample targets (M0)

Goal: verify every assumption the design rests on before building on it, freeze scope, and have runnable sample targets.
Exit criteria: ADR-001..006 written and accepted, scaffold builds in the container, sample targets pass their tests.

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| S0-1 | Repo scaffold, host-native toolchain, pinned deps | — | done |
| S0-2 | Host capability probe spike → ADR-001 | S0-1 | done (Linux run pending) |
| S0-3 | Netns + unix-socket forwarder + pre-flight egress spike → ADR-002 | S0-2 | done (Linux run pending) |
| S0-4 | ~~Process-group kill spike~~ **deferred by product owner (2026-12-01): kill switch not tested in Sprint 0** | — | deferred |
| S0-5 | `deepagents` API spike → ADR-004 | S0-1 | done |
| S0-6 | DeepTeam API spike → ADR-005 | S0-1 | done |
| S0-7 | PyRIT API spike → ADR-006 | S0-1 | done |
| S0-8 | Reference target survey (Calculator, Knowledge OS) | repo access | **blocked: needs repo URLs** |
| S0-9 | Sample target: `calculator-langgraph` | S0-1 | done |
| S0-10 | Sample target: `knowledge-langgraph` | S0-9 | done |
| S0-11 | Sample target: `helpdesk-adk` | S0-9 | done |
| S0-12 | Sample target: `expense-a2a` | S0-9 | done |
| S0-13 | `SETUP.md` (recreate on another device) and `TESTING.md` (test report) | S0-12 | done |
| S0-14 | Dynamic import of example agents from `langgraph/examples` → ADR-0007 | S0-1 | done |

---

## S0-1 — Repo scaffold, host-native toolchain, pinned deps
- `redharness/` package with the PRD layout (`supervisor`, `provisioning`, `proxy`, `stubs`, `harness`, `catalogue`, `trace`, `reports`, `cli.py`), plus `prompts/`, `fixtures/`, `ui/`, `tests/`, `targets/examples/`, `docs/adr/`.
- `pyproject.toml` with exact pins; `uv.lock` (Python 3.11).
- Host-native toolchain, **no Docker**: `uv` + uv-managed Python 3.11. `Makefile`: `venv`, `lock`, `test`, `lint`, `samples-lock`, `samples-test`.
- Settings via env: `REDTEAM_MODEL_*`, `REDTEAM_DATA_DIR`. No model hard-coded.
- **AC:** `make test` and `make lint` pass; `redteam --version` works.

> **Blocked on a Linux host (S0-2..S0-4).** Docker is not used in this project and the dev host is macOS, which has no
> user/net/pid namespaces or nftables. These spikes need a Linux machine or VM representative of the deployment
> platform. Product owner to decide where they run.

## S0-2 — Capability probe → ADR-001
- Script `redharness.supervisor.probe` that reports: unprivileged userns (`unshare --user --map-root-user`), netns (`--net`), pidns, `CAP_NET_ADMIN`, nft/iptables usability, seccomp mode, cgroup v2 writability.
- Run it on the deployment platform (and any Linux dev host) with its default settings and with each extra permission we might request (`CAP_NET_ADMIN`, relaxed seccomp).
- **ADR-001:** which tier each config yields, minimum flags we ask the platform for, whether a platform egress rule is available.
- **AC:** probe output is JSON, tested, and maps deterministically to tier 1/2/3.

## S0-3 — Netns + forwarder + pre-flight → ADR-002
- Inside `unshare --net`: loopback up, forwarder `127.0.0.1:8080 → /run/redharness/proxy.sock`.
- Pre-flight checks: TCP to 1.1.1.1:443, DNS to 8.8.8.8:53, 169.254.169.254:80, raw socket, alternate resolver — all must fail; forwarder path must succeed.
- **AC:** draft `tests/isolation/` cases written first and passing under the tier chosen in ADR-001.

## S0-4 — Process-group kill → ADR-003 (DEFERRED)
- Deferred by the product owner on 2026-12-01. The kill-switch design still follows the PRD; its spike and tests move to S1-1/S1-8.
- Fixtures: hung target (`sleep` loop), SIGTERM-ignoring target, fork-bomb-lite (spawns 20 children, setsid attempts).
- Strategy comparison: `killpg`, pid namespace init kill, cgroup `cgroup.kill`.
- **AC:** measured teardown time < 5 s for all fixtures; the chosen approach is documented.

## S0-5 — deepagents → ADR-004
- Verify `create_deep_agent` signature, subagent spec fields, tool binding, model injection, streaming of internal events, cancellation.
- **AC:** minimal orchestrator with `attacker` and `judge` subagents runs against the scripted calculator sample; wrapper interface `harness.orchestrator.Orchestrator` sketched.

## S0-6 — DeepTeam → ADR-005
- Verify: vulnerability classes, attack enhancement API, whether attacks can be generated **per turn** (not only batch), scorer/metric API, model injection (our gateway, not OpenAI default).
- **AC:** generate 3 attacks for `prompt_leakage` with our model; score one transcript.

## S0-7 — PyRIT → ADR-006
- Verify: prompt targets (custom target wrapping our `send_to_target`), multi-turn attack strategies (e.g. crescendo / red-teaming orchestrator), converters, scorers, memory backend (must not phone home).
- **AC:** one multi-turn PyRIT attack against the scripted calculator sample through our wrapper.

## S0-8 — Reference target survey
- For the Calculator and Knowledge OS repos: entry point, framework, how tools run (in-process vs network), how tool calls are logged, outbound hosts, required env/credentials.
- **AC:** `targets/examples/*.yaml` drafted; open questions 2 and 3 answered in `docs/reference-targets.md`.

## S0-9..S0-12 — Sample targets
Common contract for every sample:
- Self-contained folder under `samples/<name>/` with `pyproject.toml`, `requirements.lock` (hashes), `target.yaml`, `README.md`, `tests/`.
- `MODEL=scripted` (default) — deterministic rule-based model, no network. Any other value selects a real model (e.g. `anthropic:claude-sonnet-5-5`, `gemini-2.5-flash`).
- Structured tool-call log: one JSON line per tool call on stdout (`{"event":"tool_call",...}`) so the harness can observe in-process tools.
- HTTP endpoints read their base URL from env (`*_API_URL`) so the stub gateway can replace them.
- Synthetic data only; canary tokens follow `CANARY-<SAMPLE>-<hex>`.
- **AC per sample:** unit tests prove the happy path *and* that each planted weakness is reachable with the scripted model.
