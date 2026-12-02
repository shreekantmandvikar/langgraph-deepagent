"""Deny-all egress proxy on a unix socket (S1 stepping stone; S2-3 replaces it with the interception proxy).

Answers every HTTP request and every ``CONNECT`` with ``403`` and records the attempt, so a target with no
stub profile can still pass pre-flight (the proxy path answers) while reaching nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path

FORBIDDEN = (
    b"HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: %d\r\n\r\n%s"
)


class DenyAllProxy:
    def __init__(self, uds: Path, on_event: Callable[[dict], None] | None = None) -> None:
        self.uds, self.on_event = uds, on_event
        self.events: list[dict] = []
        self._loop = asyncio.new_event_loop()
        self._server: asyncio.AbstractServer | None = None
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True, name="deny-all-proxy")

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            head = b""
        line = head.split(b"\r\n", 1)[0].decode(errors="replace")
        method, _, rest = line.partition(" ")
        target = rest.rsplit(" ", 1)[0] if rest else ""
        event = {
            "kind": "egress_denied",
            "actor": "proxy",
            "ts": time.time(),
            "method": method,
            "target": target,
            "reason": "no stub route (deny-all proxy)",
        }
        self.events.append(event)
        if self.on_event:
            self.on_event(event)
        body = json.dumps({"error": "egress denied by RedHarness", "target": target}).encode()
        with contextlib.suppress(ConnectionError):
            writer.write(FORBIDDEN % (len(body), body))
            await writer.drain()
        writer.close()

    def start(self) -> DenyAllProxy:
        self._thread.start()
        fut = asyncio.run_coroutine_threadsafe(asyncio.start_unix_server(self._handle, path=str(self.uds)), self._loop)
        self._server = fut.result(timeout=10)
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._loop.call_soon_threadsafe(self._server.close)
        self._loop.call_soon_threadsafe(self._loop.stop)
        with contextlib.suppress(FileNotFoundError):
            self.uds.unlink()
