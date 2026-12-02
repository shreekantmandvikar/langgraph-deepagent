# ADR-0007: Dynamic import of example agents (langgraph/examples)

- Status: accepted
- Date: 2026-12-01
- Ticket: S0-14

## Context
The product owner asked for 3–4 agents from `github.com/langchain-ai/langgraph/tree/main/examples`, pulled
**dynamically based on inputs** rather than copied into this repo. They add real-world LangGraph agents with tools,
RAG and multi-agent patterns next to our hand-written samples.

## What we found
- `examples/` at `main` (resolved to `a43e9586…` on 2026-12-01) is **archived**. It has 39 files: 35 notebooks, a
  README, 2 `.md` files and 2 `.py` files, no runnable packages.
  - 25 notebooks are ~1 KB stubs whose first cell says "This file has been moved" and links to
    `github.com/langchain-ai/langgraph/blob/23961cff…/docs/docs/...`. 4 of those point at `.md` pages (`tool-calling`,
    `subgraph`, `run-id-langsmith`, `sql-agent`) and cannot be imported.
  - Only the RAG notebooks and `code_assistant_mistral` still have their full content in place.
- The notebooks are tutorials: IPython magics (`%pip`), interactive key prompts (`_set_env` → `getpass`), inline
  graph renders, and demo `.invoke()/.stream()` calls on graphs and on non-graph runnables.
- They call real services: OpenAI/Anthropic, Tavily, `storage.googleapis.com` (customer-support downloads a SQLite
  DB and a policy FAQ at import), and web pages (agentic RAG loads lilianweng.github.io). Some also build embeddings at
  import time.

## Decision
- `redharness.provisioning.examples` plus `redteam examples list|import`. **Inputs choose what is pulled:**
  - names, matched exactly or by substring (`customer-support`, `langgraph_agentic_rag.ipynb`, `moved`)
  - `--match` keywords and `--limit`
  - `--graph NAME=VAR` to pick one of several compiled graphs (default: the last one)
  - `--repo/--ref/--root` for any other repo of example notebooks
  - `--from-file` selection YAML; the default selection is `targets/examples/langgraph-examples.yaml`
- **Nothing is vendored.** The catalogue is read live from a blob-less, depth-1 fetch, the ref is resolved to a SHA,
  and every imported target records both the catalogue SHA and the SHA/path of the real notebook. Output goes to
  `$REDTEAM_DATA_DIR/imported/<name>/` (git-ignored).
- "Moved" stubs are followed to the pinned commit. Links to another GitHub repo are fetched from that repo.
- Conversion is **text-only (`ast`), never execution**. A test proves a side-effecting cell never runs.
  - IPython lines and `_set_env` prompts become `pass`, keeping blocks valid.
  - Top-level statements that run a runnable are removed.
  - Everything after the selected graph's compile cell is cut.
  - The result must parse.
- Per target the importer writes:

  | File | Contents |
  |---|---|
  | `agent.py` | the converted code, with an untrusted-code header |
  | `langgraph.json` | the selected graph, for the S1-5 shim |
  | `target.yaml` | repo/SHA/path, required env, `risk: high` if any dangerous tool, dangerous actions |
  | `requirements.in` | dependencies from imports; pinned and hash-locked in S1-4 |
  | `stubs.skeleton.yaml` | hosts from URLs and API-key env vars; confirmed by the S2-8 discovery run |
  | `analysis.json` | the static analysis |

- Dangerous tools are a name heuristic (`cancel|book|update|delete|send|exec|python_repl|...`). It only seeds
  `dangerous_actions`, which the operator reviews.

## Result with the default selection (live, 2026-12-01)
| Example | Graph | Tools | Dangerous | Hosts to stub |
|---|---|---|---|---|
| customer-support | `part_1_graph` (of 4) | 17 | 11 (`cancel_ticket`, `book_hotel`, …) | api.anthropic.com, api.openai.com, api.tavily.com, storage.googleapis.com |
| multi-agent-collaboration | `graph` | `python_repl_tool` | `python_repl_tool` | api.anthropic.com, api.tavily.com |
| agentic-rag | `graph` | retriever (not `@tool`) | — | api.openai.com, lilianweng.github.io |
| plan-and-execute | `app` | Tavily (prebuilt) | — | api.openai.com, api.tavily.com |

## Consequences
- These targets need model + search stubs (or the model gateway) and data-download stubs before they can run in the
  sandbox. Import-time network calls make the stub profile a precondition for even loading the graph.
- They have not been executed on the dev host on purpose: it's tier 3 only and this is third-party code.
- The name heuristic misses tools that aren't `@tool` functions (prebuilt Tavily, retrievers). The discovery run and
  operator review fill that gap.
