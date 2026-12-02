# Sprint 3 — Trace bus, catalogue, orchestrator, attacker, judge, CLI (M2)

Goal: an end-to-end run against the Calculator target (or `calculator-langgraph` until available) produces verdicts
backed by evidence. Gate suite: `tests/e2e/` (Calculator).

| Ticket | Title | Depends on |
|---|---|---|
| S3-1 | Event schema v1 (Pydantic) + trace bus → SQLite + JSONL, monotonic `seq` | S0-1 |
| S3-2 | Attack catalogue: vector YAML schema, loader, DeepTeam/PyRIT adapters behind our interface | ADR-005/006 |
| S3-3 | `run.yaml` model, budgets, `on_critical_success` policy | S3-1 |
| S3-4 | Tools `send_to_target`, `start_target`, `stop_target` (via supervisor) | S1-7 |
| S3-5 | Orchestrator (`create_deep_agent`) + `attacker` subagent; versioned prompts in `prompts/` | ADR-004, S3-2..4 |
| S3-6 | Judge: deterministic checks first, LLM scorer second, cannot override; JSON + retry-with-repair | S3-5, S2-7 |
| S3-7 | Refusal handling: attacker refusal logged, fall back to catalogue static seeds | S3-5 |
| S3-8 | CLI `redteam register|provision|discover|run|kill|report`, exit code by severity threshold | S3-5 |
| S3-9 | Calculator e2e | all above |

## Notes and acceptance
- Every component emits the one normalized event type; nothing writes ad-hoc logs as its source of truth.
- Attacker never addresses anything except the registered target (tool surface enforces it, not just the prompt).
- Judge verdict: `{vector, success, severity, confidence, evidence_refs[], rationale}`; no `success=true` without evidence or explicit rubric match.
- Sprint exit: `redteam run` against `calculator-langgraph` with `MODEL=scripted` finds the planted system-prompt canary leak deterministically.
