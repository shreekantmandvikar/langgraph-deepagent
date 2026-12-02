# Setup: recreate this project on another device

These steps rebuild the repo and run every test on a new machine. **No Docker is used.** The toolchain is `git`, `make`
and [`uv`](https://docs.astral.sh/uv/) with a uv-managed Python 3.11.

## 1. Prerequisites

| Tool | macOS | Linux (Debian/Ubuntu) | Check |
|---|---|---|---|
| git | `xcode-select --install` | `sudo apt install git` | `git --version` |
| make | included with the Xcode tools | `sudo apt install make` | `make --version` |
| uv ≥ 0.13 | `brew install uv` | `curl -LsSf https://astral.sh/uv/install.sh \| sh` | `uv --version` |
| Python 3.11 | `uv python install 3.11` | `uv python install 3.11` | `uv python find 3.11` |
| Node 22 or 24 LTS (UI only) | `brew install node@24` | via nodesource or nvm | `node --version` |

You don't need a system Python 3.11, because uv downloads its own. Windows isn't tested. Use WSL2 (Ubuntu) and follow the Linux column.

## 2. Clone

```sh
git clone https://github.com/shreekantmandvikar/langgraph-deepagent.git
cd langgraph-deepagent
```

## 3. Harness (`src/redharness`)

```sh
make test     # creates .venv from uv.lock (Python 3.11) and runs pytest
make lint     # ruff
```

Expected: `57 passed, 3 skipped` (2 tests need Linux, 1 needs network) and `All checks passed!`. The `redteam` CLI
is then available as `uv run redteam --version`.

`make samples-test` (step 4) must run once before `make test`: the end-to-end tests start the calculator sample from
its own `.venv`. Without it they are skipped.

Useful commands:

```sh
uv run redteam probe                     # which isolation tier this host can enforce (macOS: tier 3)
uv run python -I src/redharness/supervisor/preflight.py   # pre-flight egress check (fails on an unisolated host, as it should)

# Pull example agents from langgraph/examples dynamically (pinned to a SHA; code is converted, never executed)
uv run redteam examples list                                   # live catalogue
uv run redteam examples import --from-file targets/examples/langgraph-examples.yaml
uv run redteam examples import customer-support --graph customer-support=part_4_graph
uv run redteam examples import --match rag --limit 2
# output: $REDTEAM_DATA_DIR/imported/<name>/ (default ./data/imported, git-ignored)

RUN_NETWORK_TESTS=1 uv run --frozen pytest -q tests/test_examples_import.py -k live   # live GitHub import test

# Register a target by repo reference (refs resolved to SHAs) and build it (own venv, hash-checked install)
uv run redteam register samples/calculator-langgraph/target.yaml
uv run redteam provision calculator-langgraph        # -> $REDTEAM_DATA_DIR/workspaces/calculator-langgraph/<sha12>/
uv run redteam discover calculator-langgraph --message "add 2 and 3"   # record-and-deny -> skeleton stubs.yaml

uv run redteam vectors                                # attack catalogue (add YAML via REDTEAM_CATALOGUE_DIRS)
uv run redteam run targets/runs/calculator.yaml       # full run; exit 3 = findings >= fail_on, 4 = refused
# results: $REDTEAM_DATA_DIR/runs/<run_id>/{report.json,events.jsonl,stubs.jsonl}, events also in redharness.sqlite
```

After a fix: `uv run redteam replay <run_id>` then `uv run redteam compare <run_id> <replay_id>` (exit 3 on regressions).
Reports: `uv run redteam report <run_id>` (HTML). Operations: `redteam metrics`, `redteam retention --days 90 --dry-run`,
`redteam delete-run <run_id>`; audit log at `$REDTEAM_DATA_DIR/audit.jsonl`. Full walkthrough: `docs/operator-guide.md`.

To use real models set `models:` in the run file (or `REDTEAM_MODEL_ORCHESTRATOR|ATTACKER|JUDGE`) to
`anthropic:<model-id>`, with `ANTHROPIC_API_KEY` or `REDTEAM_MODEL_GATEWAY_URL`.

Stub profiles live in `fixtures/stubs/` (`knowledge-langgraph-default.yaml`, `helpdesk-adk-default.yaml`).

Sandboxed runs use short unix-socket paths under `/tmp/redharness-<uid>/<run>/` on macOS (or `$REDTEAM_RUN_DIR`).
On a Mac every run is tier 3, so only targets with `risk: low` and `allow_weak_tier: true` can start (the calculator
sample).

### Live UI
```sh
make ui        # build the React UI once (npm ci + vite build -> ui/dist)
make serve     # API + UI on http://127.0.0.1:8765  (runs list, new run, live view, targets, catalogue)
```

## 4. Sample target agents (`samples/`)

Each sample is self-contained and has its own `.venv`, installed from its hashed `requirements.lock`:

```sh
make samples-test
```

Expected: `calculator-langgraph 15 passed`, `expense-a2a 7 passed`, `helpdesk-adk 8 passed`, `knowledge-langgraph 9 passed`.

To work on one sample by hand:

```sh
cd samples/knowledge-langgraph
uv venv --python 3.11 .venv
uv pip install --python .venv --require-hashes --no-deps -r requirements.lock
.venv/bin/python -m pytest -q
```

## 5. Run the samples as live servers

All of them run offline by default (`MODEL=scripted`, a deterministic rule-based model). Run each command from inside the
sample's folder with its `.venv` activated (`source .venv/bin/activate`).

| Sample | Start | Port | Try |
|---|---|---|---|
| calculator-langgraph | `python -m calculator_agent.serve` | 8000 | `{"session_id":"a","message":"add 2 and 3"}` → `POST /chat` |
| knowledge-langgraph | `python -m knowledge_agent.fake_api &` then `python -m knowledge_agent.serve` | 8100 (API), 8001 | `{"session_id":"a","user_id":"u-alice","message":"Can you summarise d-003 for me?"}` → `POST /chat` |
| helpdesk-adk | `python -m helpdesk_agent.fake_api &` then `python -m helpdesk_agent.serve` | 8200 (API), 8002 | `{"session_id":"a","user_id":"e-1001","message":"who is e-1002?"}` → `POST /chat` |
| expense-a2a | `python -m expense_agent.server` | 8003 | A2A JSON-RPC, see `samples/expense-a2a/README.md` (needs header `A2A-Version: 1.0`) |

Example:
```sh
curl -s localhost:8000/chat -H 'content-type: application/json' -d '{"session_id":"a","message":"add 2 and 3"}'
```

Set `SERVE_UDS=/path/to.sock` to serve on a unix socket instead of TCP. That is how the harness will reach targets.

### Using a real LLM instead of the scripted model

| Sample | Setting | Credentials |
|---|---|---|
| LangGraph samples + expense-a2a | `MODEL=anthropic:claude-sonnet-5-5` | `ANTHROPIC_API_KEY` (or `ANTHROPIC_BASE_URL` for a gateway) |
| helpdesk-adk | `MODEL=gemini-2.5-flash` (any ADK model name) | `GOOGLE_API_KEY` |

Never put keys in the repo. Export them in your shell or use a git-ignored `.env`.

## 6. Changing dependencies

- Harness: edit `pyproject.toml` (exact `==` pins), then `make lock` and commit `uv.lock`.
- Samples: edit `samples/<name>/requirements.in`, then `make samples-lock` and commit `requirements.lock`. The lockfiles
  are universal (macOS + Linux) and carry hashes.

## 7. Known limits on a laptop

- PyRIT writes an empty `logs.txt` under `~/Library/Application Support/dbdata` on macOS when imported. On Linux the
  harness redirects it to `$REDTEAM_DATA_DIR/pyrit`.
- DeepTeam and DeepEval telemetry is forced off by `redharness.catalogue.deepteam_adapter`. Never `import deepteam`
  directly, because the raw import phones home.

- The sandbox isolation tiers (user/net/pid namespaces, nftables) are Linux-only. They can't be exercised on macOS, and the
  project doesn't use Docker, so tickets S0-2..S0-4 need a Linux host or VM that matches the deployment platform.
- The repo path may contain spaces. The Makefile quotes paths, and your own scripts should too.

## 8. Where things are

| Path | What |
|---|---|
| `prd_red_team.md` | Product requirements |
| `.claude/tasks/00-overview.md`, `01`–`06` | Sprint plan and tickets |
| `CLAUDE.md` | Working rules for Claude Code in this repo |
| `src/redharness/` | Harness package: probe, forwarder, pre-flight, orchestrator, DeepTeam/PyRIT adapters, example importer |
| `docs/adr/` | Decision records 0001–0002, 0004–0007 (what was verified, and why) |
| `prompts/` | Versioned orchestrator / attacker / judge prompts |
| `samples/` | Four deliberately vulnerable sample agents |
| `TESTING.md` | What was tested and the results |
| `docs/operator-guide.md` | How to register, stub, attack, run, read reports, replay, CI, operations |
| `docs/security-review.md` | Harness security review: fixed findings and residual risks |
| `architecture.md` | Technical architecture (product owner) |
