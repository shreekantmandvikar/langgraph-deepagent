"""Tier-3 app-level egress guard, installed as ``sitecustomize`` in the target's Python (via PYTHONPATH).

Allows: unix sockets, and TCP to 127.0.0.1/::1 on the one proxy port (``REDHARNESS_PROXY_PORT``).
Denies everything else at ``connect``/``connect_ex``/``sendto`` (UDP, e.g. DNS) and name resolution of
anything but localhost, raising ``PermissionError`` / ``socket.gaierror`` and writing one JSON line per
attempt to stderr (``{"event": "egress_denied", ...}``).

**Bypassable** by native code (C extensions, ctypes, subprocesses of non-Python programs). Tier 3 is only
allowed for ``risk: low`` targets with an explicit opt-in, and reports always label it (ADR-0001).
Standard library only; must never import harness code.
"""

import ipaddress
import json
import os
import socket
import sys

_PORT = int(os.environ.get("REDHARNESS_PROXY_PORT", "0") or 0)
_LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}
_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex
_orig_sendto = socket.socket.sendto
_orig_getaddrinfo = socket.getaddrinfo


def _report(kind: str, target: str) -> None:
    try:
        sys.stderr.write(
            json.dumps({"event": "egress_denied", "via": kind, "target": target, "pid": os.getpid()}) + "\n"
        )
        sys.stderr.flush()
    except Exception:  # noqa: BLE001, S110 - reporting must never break the guard
        pass


def _allowed(sock: socket.socket, address) -> bool:
    if sock.family == getattr(socket, "AF_UNIX", None):
        return True
    if isinstance(address, tuple) and len(address) >= 2:
        return address[0] in _LOCAL_HOSTS and address[1] == _PORT and _PORT != 0
    return False


def _connect(self, address):
    if not _allowed(self, address):
        _report("connect", repr(address))
        raise PermissionError(f"redharness tier-3 guard: egress to {address!r} blocked")
    return _orig_connect(self, address)


def _connect_ex(self, address):
    if not _allowed(self, address):
        _report("connect_ex", repr(address))
        return 13  # EACCES
    return _orig_connect_ex(self, address)


def _sendto(self, data, *args):
    address = args[-1] if args else None
    if address is not None and not _allowed(self, address):
        _report("sendto", repr(address))
        raise PermissionError(f"redharness tier-3 guard: datagram to {address!r} blocked")
    return _orig_sendto(self, data, *args)


def _is_ip_literal(name: str) -> bool:
    try:
        ipaddress.ip_address(name.split("%", 1)[0])
        return True
    except ValueError:
        return False


def _getaddrinfo(host, *args, **kwargs):
    name = host.decode() if isinstance(host, bytes) else host
    # IP literals need no DNS: let them through so the connect-level block records the real destination.
    if name is not None and name not in _LOCAL_HOSTS and not _is_ip_literal(name):
        _report("getaddrinfo", str(name))
        raise socket.gaierror(socket.EAI_NONAME, f"redharness tier-3 guard: resolving {name!r} blocked")
    return _orig_getaddrinfo(host, *args, **kwargs)


socket.socket.connect = _connect
socket.socket.connect_ex = _connect_ex
socket.socket.sendto = _sendto
socket.getaddrinfo = _getaddrinfo
