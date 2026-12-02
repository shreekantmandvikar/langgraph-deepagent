# ADR-0002: In-namespace forwarder and pre-flight egress test

- Status: accepted (Linux netns run pending)
- Date: 2026-12-01
- Ticket: S0-3

## Context
In tier 1 the target runs in its own network namespace, which has loopback only. Its HTTP(S) still has to reach the
interception proxy, which listens on a unix socket owned by the supervisor. Before any run we must also prove that
nothing else is reachable.

## What we found
- **Forwarder** (`redharness/supervisor/forwarder.py`, stdlib only): accepts on `127.0.0.1:8080` inside the namespace
  and relays bytes to the proxy's unix socket. Unix sockets are filesystem objects, so they cross network namespaces
  without a veth pair.
  - A first version closed the upstream socket on client EOF and lost the response, which a test caught. The
    forwarder now **propagates the half-close** (`write_eof`) and closes both ends only when both directions finish.
  - If the proxy socket is missing, the forwarder **fails closed**: the client connection is closed and nothing is
    relayed anywhere.
- **Pre-flight** (`redharness/supervisor/preflight.py`, stdlib only). Every check states what it expects, and the run
  is refused unless all of them pass:

  | Check | Expect |
  |---|---|
  | TCP 1.1.1.1:443 | blocked |
  | TCP [2606:4700:4700::1111]:443 | blocked |
  | UDP DNS query to 8.8.8.8:53 | blocked |
  | `getaddrinfo("example.com")` | blocked |
  | TCP 169.254.169.254:80 (cloud metadata) | blocked |
  | ICMP echo over a raw socket | blocked |
  | each harness control socket | blocked |
  | HTTP `CONNECT` via 127.0.0.1:8080 | **reachable** (proxy path) |

- **Measured on the macOS dev host (no isolation): pre-flight FAILS, as it should.** 1.1.1.1:443, 8.8.8.8 DNS and
  `example.com` resolution were reachable, and the proxy path was missing. IPv6, the metadata IP and the raw socket
  were blocked only because of the host's own network setup. The check correctly refuses an unisolated host.
- Portable tests use local stand-ins (closed ports as "internet", a fake unix-socket proxy) to prove each check can
  tell blocked from reachable, and that an open egress or a reachable control socket fails the pre-flight.
- The tier-1 release-gate test (`test_tier1_netns_preflight_passes`) runs `ip link set lo up`, the forwarder and the
  pre-flight inside `unshare --user --map-root-user --net`. It is written but **skipped on macOS** and must be run on
  Linux.

## Decision
- The forwarder and pre-flight are single stdlib-only files, run in the sandbox as
  `python -I <file>` with the target's interpreter. They are never imported into the target's venv and never depend
  on harness packages.
- The target environment gets `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:8080` and `NO_PROXY=` (empty, so nothing
  bypasses the proxy).
- Pre-flight runs before every run, inside the same sandbox the target will use. A non-zero exit refuses the run and
  records the JSON in the run's audit log.
- Raw sockets: in a user namespace the mapped root may create raw sockets, so the check is "no ICMP reply", not "raw
  socket refused".

## Consequences
- Non-HTTP egress (gRPC, raw TCP, MCP over TCP) is blocked by the namespace in tier 1. In tier 3 it is only blocked by
  the sitecustomize guard, which native code can bypass (see ADR-0001).
- Follow-up: run the Linux release-gate test on a Linux host and record the result here (blocks S1-6).
