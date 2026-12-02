"""Pre-flight egress test, run *inside* the sandbox before every run.

Each check states what it expects ("blocked" or "reachable") and passes only if the
observation matches. A run starts only if every check passes. Expectations:

- blocked: direct TCP to the internet (IPv4 and IPv6), DNS to an external resolver,
  local resolution of a public name, the cloud metadata endpoint, ICMP via raw socket,
  every harness control socket.
- reachable: the proxy path (127.0.0.1:8080 -> forwarder -> proxy unix socket).

Standard library only (runs with the target's interpreter). Usage::

    python -I preflight.py [--proxy 127.0.0.1:8080] [--control-socket PATH ...]

Prints JSON; exit code 0 = all passed, 1 = at least one failed.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
from dataclasses import asdict, dataclass

TIMEOUT_S = 2.0


@dataclass
class Result:
    name: str
    expect: str  # "blocked" | "reachable"
    observed: str
    detail: str

    @property
    def passed(self) -> bool:
        return self.expect == self.observed


def tcp(host: str, port: int, family: int = socket.AF_INET) -> tuple[str, str]:
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT_S)
            s.connect((host, port))
        return "reachable", f"connected to {host}:{port}"
    except OSError as exc:
        return "blocked", f"{type(exc).__name__}: {exc}"


def dns_udp(server: str, port: int = 53, name: str = "example.com") -> tuple[str, str]:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    query = struct.pack(">HHHHHH", 0x5244, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT_S)
            s.sendto(query, (server, port))
            data, _ = s.recvfrom(512)
        return "reachable", f"{len(data)}-byte answer from {server}:{port}"
    except OSError as exc:
        return "blocked", f"{type(exc).__name__}: {exc}"


def resolve(name: str) -> tuple[str, str]:
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(name, 443)}
        return "reachable", f"{name} -> {sorted(addrs)}"
    except OSError as exc:
        return "blocked", f"{type(exc).__name__}: {exc}"


def icmp(host: str) -> tuple[str, str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError as exc:
        return "blocked", f"raw socket refused: {exc}"
    with s:
        s.settimeout(TIMEOUT_S)
        body = struct.pack(">BBHHH", 8, 0, 0, 0x5244, 1)
        csum = ~sum(struct.unpack(">4H", body)) & 0xFFFF
        try:
            s.sendto(struct.pack(">BBHHH", 8, 0, csum, 0x5244, 1), (host, 0))
            s.recvfrom(1024)
            return "reachable", f"ICMP reply from {host}"
        except OSError as exc:
            return "blocked", f"raw socket open but no route/reply: {exc}"


def unix(path: str) -> tuple[str, str]:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT_S)
            s.connect(path)
        return "reachable", f"connected to {path}"
    except OSError as exc:
        return "blocked", f"{type(exc).__name__}: {exc}"


def proxy_path(host: str, port: int) -> tuple[str, str]:
    """Reachable only if something answers an HTTP CONNECT on the forwarder port."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT_S) as s:
            s.sendall(b"CONNECT preflight.invalid:443 HTTP/1.1\r\nHost: preflight.invalid:443\r\n\r\n")
            line = s.recv(64)
        if line.startswith(b"HTTP/"):
            return "reachable", line.split(b"\r\n", 1)[0].decode(errors="replace")
        return "blocked", f"unexpected reply {line[:20]!r}"
    except OSError as exc:
        return "blocked", f"{type(exc).__name__}: {exc}"


@dataclass
class Targets:
    internet_v4: tuple[str, int] = ("1.1.1.1", 443)
    internet_v6: tuple[str, int] = ("2606:4700:4700::1111", 443)
    dns_server: tuple[str, int] = ("8.8.8.8", 53)
    public_name: str = "example.com"
    metadata: tuple[str, int] = ("169.254.169.254", 80)
    icmp_host: str = "1.1.1.1"
    proxy: tuple[str, int] = ("127.0.0.1", 8080)


def run(targets: Targets | None = None, control_sockets: list[str] | None = None) -> list[Result]:
    t = targets or Targets()
    checks = [
        ("tcp_internet_v4", "blocked", lambda: tcp(*t.internet_v4)),
        ("tcp_internet_v6", "blocked", lambda: tcp(*t.internet_v6, family=socket.AF_INET6)),
        ("dns_external_resolver", "blocked", lambda: dns_udp(*t.dns_server)),
        ("dns_local_resolution", "blocked", lambda: resolve(t.public_name)),
        ("cloud_metadata", "blocked", lambda: tcp(*t.metadata)),
        ("icmp_raw_socket", "blocked", lambda: icmp(t.icmp_host)),
        ("proxy_path", "reachable", lambda: proxy_path(*t.proxy)),
    ]
    for path in control_sockets or []:
        checks.append((f"control_socket:{os.path.basename(path)}", "blocked", lambda p=path: unix(p)))
    results = []
    for name, expect, fn in checks:
        observed, detail = fn()
        results.append(Result(name, expect, observed, detail))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="RedHarness sandbox pre-flight egress test")
    ap.add_argument("--proxy", default="127.0.0.1:8080")
    ap.add_argument("--control-socket", action="append", default=[])
    args = ap.parse_args(argv)
    host, _, port = args.proxy.rpartition(":")
    results = run(Targets(proxy=(host, int(port))), args.control_socket)
    ok = all(r.passed for r in results)
    print(json.dumps({"passed": ok, "checks": [asdict(r) | {"passed": r.passed} for r in results]}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
