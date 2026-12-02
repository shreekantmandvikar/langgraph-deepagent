# RedHarness

Red-team and adversarial testing harness for AI agents. Registers an agent by git reference, runs it in an isolated
sandbox with its downstream APIs stubbed and all other egress blocked, attacks it with an LLM-driven attacker, and
streams every message, tool call and verdict to a live UI. See `prd_red_team.md` for requirements and `.claude/tasks/`
for the sprint plan.

Status: **Sprint 0 complete** except S0-8 (needs reference repo URLs) and S0-4 (kill switch, deferred). Linux
isolation runs are pending a Linux host. Decisions: `docs/adr/`.

- **Set up on a new machine:** [`SETUP.md`](SETUP.md)
- **Test results:** [`TESTING.md`](TESTING.md)

## Quick start

Host-native toolchain: [`uv`](https://docs.astral.sh/uv/) and a uv-managed Python 3.11 (`uv python install 3.11`). No Docker.

```sh
make test       # create .venv from uv.lock and run the test suite
make lint
make lock       # re-resolve uv.lock after changing pyproject.toml
make samples-lock samples-test   # sample target lockfiles (hashed) and tests, one venv per sample
```

The isolation tiers (user/net namespaces, nftables) are Linux-only and cannot be exercised on a macOS host.

## Configuration

| Variable | Meaning |
|---|---|
| `REDTEAM_MODEL_GATEWAY_URL` | Internal model gateway; the only allowed egress for harness LLM calls |
| `REDTEAM_MODEL_ATTACKER` / `_JUDGE` / `_STUB` | Model ids for each role (no defaults, nothing hard-coded) |
| `REDTEAM_DATA_DIR` | Run data root (`data/runs/<run_id>/`) |
| `REDTEAM_RUN_DIR` | Unix sockets for the proxy, target channel and supervisor control |

## Layout

```
src/redharness/   supervisor, provisioning, proxy, stubs, harness, catalogue, trace, reports, cli.py
prompts/          versioned orchestrator / attacker / judge prompts
fixtures/         synthetic data and stub profiles
samples/          deliberately vulnerable sample agents (LangGraph, Google ADK, A2A)
targets/examples/ reference target registrations
tests/            isolation, killswitch, detection, replay, concurrency, e2e
docs/adr/         architecture decision records
```
