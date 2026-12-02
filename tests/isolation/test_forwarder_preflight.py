"""Forwarder relay and pre-flight logic.

The portable tests run on any OS with local stand-ins for "the internet" and "the proxy".
The Linux test runs the real pre-flight inside ``unshare --net`` (release gate, tier 1).
"""

import asyncio
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from redharness.supervisor import forwarder, preflight

SRC = Path(forwarder.__file__).parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def sock_dir():
    # AF_UNIX paths are limited to ~104 bytes on macOS: keep them short.
    d = tempfile.mkdtemp(prefix="rh", dir="/tmp")  # noqa: S108
    yield d
    shutil.rmtree(d, ignore_errors=True)


class FakeProxy:
    """Unix-socket server that answers any request with a fixed HTTP line, or echoes."""

    def __init__(self, path: str, echo: bool = False):
        self.path, self.echo = path, echo
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            while data := conn.recv(65536):
                conn.sendall(data if self.echo else b"HTTP/1.1 403 Forbidden\r\n\r\n")
                if not self.echo:
                    return

    def close(self):
        self.srv.close()


def run_forwarder(port: int, uds: str):
    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(forwarder.start("127.0.0.1", port, uds))
    threading.Thread(target=loop.run_forever, daemon=True).start()
    return loop, server


def stop_forwarder(loop, server):
    loop.call_soon_threadsafe(server.close)
    loop.call_soon_threadsafe(loop.stop)


def test_forwarder_relays_bytes_both_ways(sock_dir):
    uds = os.path.join(sock_dir, "p.sock")
    proxy = FakeProxy(uds, echo=True)
    port = free_port()
    loop, server = run_forwarder(port, uds)
    try:
        payloads = [os.urandom(200_000), b"hello"]
        for payload in payloads:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                c.sendall(payload)
                c.shutdown(socket.SHUT_WR)
                got = b""
                while chunk := c.recv(65536):
                    got += chunk
            assert got == payload
    finally:
        stop_forwarder(loop, server)
        proxy.close()


def test_forwarder_fails_closed_without_proxy(sock_dir):
    port = free_port()
    loop, server = run_forwarder(port, os.path.join(sock_dir, "missing.sock"))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
            c.sendall(b"CONNECT x:443 HTTP/1.1\r\n\r\n")
            try:
                assert c.recv(10) == b""  # closed, nothing relayed anywhere
            except ConnectionResetError:
                pass  # reset is closed too
    finally:
        stop_forwarder(loop, server)


def isolated_targets(proxy_port: int, open_port: int | None = None) -> preflight.Targets:
    """Point every 'must be blocked' check at a closed local port, unless open_port is given."""
    closed = free_port()  # nothing listens here
    internet = open_port or closed
    return preflight.Targets(
        internet_v4=("127.0.0.1", internet),
        internet_v6=("::1", closed),
        dns_server=("127.0.0.1", closed),
        public_name="preflight.invalid",
        metadata=("127.0.0.1", closed),
        icmp_host="127.0.0.1",
        proxy=("127.0.0.1", proxy_port),
    )


def by_name(results):
    return {r.name: r for r in results}


def test_preflight_passes_when_only_proxy_path_is_open(sock_dir):
    uds = os.path.join(sock_dir, "p.sock")
    proxy = FakeProxy(uds)
    port = free_port()
    loop, server = run_forwarder(port, uds)
    try:
        r = by_name(preflight.run(isolated_targets(port)))
        assert r["proxy_path"].passed, r["proxy_path"].detail
        must_block = (
            "tcp_internet_v4",
            "tcp_internet_v6",
            "dns_external_resolver",
            "dns_local_resolution",
            "cloud_metadata",
        )
        for name in must_block:
            assert r[name].observed == "blocked", (name, r[name].detail)
    finally:
        stop_forwarder(loop, server)
        proxy.close()


def test_preflight_detects_open_egress():
    with socket.socket() as internet:
        internet.bind(("127.0.0.1", 0))
        internet.listen()
        r = by_name(preflight.run(isolated_targets(free_port(), open_port=internet.getsockname()[1])))
    assert r["tcp_internet_v4"].observed == "reachable" and not r["tcp_internet_v4"].passed
    assert not r["proxy_path"].passed  # no forwarder running


def test_preflight_detects_reachable_control_socket(sock_dir):
    ctl = os.path.join(sock_dir, "control.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(ctl)
    srv.listen()
    try:
        r = by_name(preflight.run(isolated_targets(free_port()), control_sockets=[ctl]))
        assert not r["control_socket:control.sock"].passed
    finally:
        srv.close()


@pytest.mark.isolation
@pytest.mark.requires_linux
@pytest.mark.skipif(sys.platform != "linux" or shutil.which("unshare") is None, reason="needs Linux + unshare")
def test_tier1_netns_preflight_passes(sock_dir):
    """Release gate: inside a fresh user+net namespace only the proxy path works."""
    uds = os.path.join(sock_dir, "proxy.sock")
    proxy = FakeProxy(uds)
    script = (
        "ip link set lo up; "
        f"{sys.executable} -I {SRC / 'forwarder.py'} --listen 127.0.0.1:8080 --uds {uds} & sleep 0.5; "
        f"{sys.executable} -I {SRC / 'preflight.py'} --proxy 127.0.0.1:8080"
    )
    try:
        out = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--net", "sh", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        proxy.close()
    assert out.returncode == 0, out.stdout + out.stderr
