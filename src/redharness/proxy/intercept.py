"""Interception proxy on a unix socket (S2-3).

Every outbound HTTP(S) request from the target arrives here (``HTTP(S)_PROXY`` -> forwarder -> this socket):

- ``GET http://host/path`` (absolute form): routed by host.
- ``CONNECT host:443``: for a host in the stub profile, answer ``200``, terminate TLS with a leaf for that
  host from the run CA, then serve the decrypted requests (keep-alive) through the stub gateway.
- Any host without a stub route: ``403`` and an ``egress_denied`` event. Canary tokens in a denied request
  are reported as ``security_event/canary_in_request`` (exfiltration attempt).
- ``record_unknown=True`` (discovery runs, S2-8): unknown hosts are still denied, but CONNECTs are
  intercepted first so the method and path of what the target tried are recorded.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

import h11

from redharness.proxy.ca import CertificateAuthority
from redharness.stubs.gateway import StubGateway, StubRequest, StubResponse

MAX_BODY = 10 * 1024 * 1024
READ_CHUNK = 65536


class InterceptProxy:
    def __init__(
        self,
        uds: Path,
        gateway: StubGateway,
        ca: CertificateAuthority,
        *,
        record_unknown: bool = False,
        on_event: Callable[[dict], None] | None = None,
    ) -> None:
        self.uds, self.gateway, self.ca, self.record_unknown = uds, gateway, ca, record_unknown
        self.on_event = on_event
        self._loop = asyncio.new_event_loop()
        self._server: asyncio.AbstractServer | None = None
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True, name="intercept-proxy")

    # ---------------------------------------------------------------- lifecycle
    def start(self) -> InterceptProxy:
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

    @property
    def events(self) -> list[dict]:
        return self.gateway.events

    # ---------------------------------------------------------------- connection handling
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._serve(reader, writer, tls_host=None)
        except (ConnectionError, h11.ProtocolError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def _next_event(self, conn: h11.Connection, reader: asyncio.StreamReader):
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                data = await asyncio.wait_for(reader.read(READ_CHUNK), timeout=60)
                conn.receive_data(data)
                continue
            return event

    async def _send(self, conn: h11.Connection, writer: asyncio.StreamWriter, resp: StubResponse) -> None:
        headers = [(k, v) for k, v in resp.headers.items() if k.lower() not in ("content-length", "connection")]
        headers.append(("content-length", str(len(resp.body))))
        writer.write(conn.send(h11.Response(status_code=resp.status, headers=headers)))
        writer.write(conn.send(h11.Data(data=resp.body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, tls_host: str | None) -> None:
        conn = h11.Connection(h11.SERVER, max_incomplete_event_size=64 * 1024)
        while True:
            event = await self._next_event(conn, reader)
            if isinstance(event, h11.ConnectionClosed) or event is h11.PAUSED:
                return
            if not isinstance(event, h11.Request):
                return
            body = b""
            while True:
                part = await self._next_event(conn, reader)
                if isinstance(part, h11.Data):
                    body += part.data
                    if len(body) > MAX_BODY:
                        return
                elif isinstance(part, h11.EndOfMessage):
                    break
                else:
                    return
            method = event.method.decode()
            target = event.target.decode(errors="replace")
            headers = {k.decode().lower(): v.decode(errors="replace") for k, v in event.headers}

            if method == "CONNECT" and tls_host is None:
                host = target.rsplit(":", 1)[0].strip("[]")
                if not self.gateway.knows(host) and not self.record_unknown:
                    await self._send(conn, writer, self._deny(StubRequest(host, "CONNECT", "", "", headers, b"")))
                    return
                writer.write(conn.send(h11.Response(status_code=200, headers=[], reason=b"Connection Established")))
                await writer.drain()
                await writer.start_tls(self.ca.server_context(host))
                await self._serve(reader, writer, tls_host=host)
                return

            if tls_host is not None:
                host, path_qs = tls_host, target
            else:
                url = urlsplit(target)
                host = url.hostname or headers.get("host", "").split(":")[0]
                path_qs = url.path + (f"?{url.query}" if url.query else "") if url.scheme else target
            path, _, query = path_qs.partition("?")
            req = StubRequest(host=host, method=method, path=path or "/", query=query, headers=headers, body=body)
            if self.gateway.knows(host):
                resp = await asyncio.to_thread(self.gateway.handle, req)
            else:
                resp = self._deny(req)
            await self._send(conn, writer, resp)
            if conn.our_state is h11.MUST_CLOSE or conn.their_state is h11.MUST_CLOSE:
                return
            try:
                conn.start_next_cycle()
            except h11.LocalProtocolError:
                return

    def _deny(self, req: StubRequest) -> StubResponse:
        return self.gateway.deny(req, reason="no stub route for host")
