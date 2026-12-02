# RedHarness UI

React 19 + Vite + TypeScript. Live view of runs over SSE (`/api/runs/{id}/events`).

```sh
make ui          # npm ci + build -> ui/dist, served by `redteam serve` at http://127.0.0.1:8765
make ui-test     # vitest: the event reducer (src/state.ts)
cd ui && npm run dev   # dev server on :5173, proxies /api to `redteam serve`
```

Screens: runs list (auto-refresh, several live runs), live run view (findings banner with evidence links,
per-vector progress and verdicts, budget meters, stub calls, egress attempts, conversation timeline with tool calls
and security events per exchange), new run, targets (register by path), attack catalogue. Recommended Node: 22 or 24
LTS (vitest 5 does not list Node 25 as supported, though it works).
