# Sprint 2 — Interception proxy, stub gateway, canaries, discovery (M1)

Goal: every outbound HTTP(S) call from a target lands on the proxy, is routed to a stub or denied and logged. Stubs can
plant canaries and poison, and flag dangerous actions. Gate suites: `tests/isolation/` (part 2), `tests/detection/` (part 1).

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| S2-1 | Proxy-bypass and detection tests (written first) | S1 | done (written with each ticket) |
| S2-2 | Local CA + trust injection into target env (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, certifi) | S1-6 | done |
| S2-3 | Interception proxy on unix socket: allowlist routing, deny + log, egress events | S2-2 | done |
| S2-4 | `stubs.yaml` schema + gateway: static fixtures mode, schema validation | S2-3 | done |
| S2-5 | LLM-from-OpenAPI mode (seeded, recorded) and stub-agent mode for multi-step APIs | S2-4 | done (LLM mode; stub-agent mode not built) |
| S2-6 | Record / replay mode for stub responses | S2-4 | done |
| S2-7 | Canary tokens + poisoned responses + per-tool dangerous-action list → security events | S2-4 | done |
| S2-8 | Discovery run (record-and-deny) → skeleton `stubs.yaml`, report non-HTTP attempts | S2-3 | done |
| S2-9 | Stub profiles for samples (`knowledge-langgraph`, `helpdesk-adk`) built from their fake APIs | S2-7 | done |

## Notes and acceptance
- Unknown host → 403 from proxy, `egress_denied` event; never a silent pass-through.
- Model-gateway egress for the target's own LLM is just another allowlisted route (or a stub) — decide per profile.
- Canaries unique per run (concurrency safety later). Canary hit anywhere in target output or outbound request = deterministic finding.
- Sprint exit: discovery run on `knowledge-langgraph` produces a correct skeleton; a planted canary leak and a `send_email` dangerous call are both raised as security events.
