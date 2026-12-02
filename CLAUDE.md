# CLAUDE.md

Requirements: `prd_red_team.md`. Plan: `.claude/tasks/00-overview.md` and sprint files `01`–`06`.

## Working rules
- Ticket = one commit (one PR). Commit subject starts with the ticket id, e.g. `S1-3: ...`.
- Show the task list for a sprint and get approval before starting it.
- Write isolation, kill-switch and detection tests **before** the code they test.
- Never weaken the egress block to make something work; refuse the run and report instead.
- Verify library APIs (deepagents, DeepTeam, PyRIT, LangGraph, ADK, a2a-sdk) against the pinned version; wrap each behind our own interface; record findings in `docs/adr/`.
- If a spike contradicts the PRD, stop and ask.
- Synthetic data only. No real credentials in code, fixtures, tests or logs.
- Pin every dependency exactly; keep `uv.lock` (harness) and `requirements.lock` with hashes (samples) in sync.

## Commands
**No Docker, for anything.** Host-native: `uv` + uv-managed Python 3.11 via `make` (`make test`, `make lint`,
`make lock`, `make samples-lock`, `make samples-test`). The repo path contains spaces: always quote it.
Linux-only isolation work (namespaces, nftables) cannot run on the macOS host; flag it instead of working around it.
