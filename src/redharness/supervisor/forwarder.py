"""TCP -> unix-socket forwarder that runs *inside* the target's network namespace.

The namespace has only loopback, so the target's ``HTTP(S)_PROXY=http://127.0.0.1:8080``
is the single way out: this process accepts on 127.0.0.1:8080 and relays bytes to the
interception proxy's unix socket on the shared filesystem (unix sockets are filesystem
objects, so they cross network namespaces; no veth needed).

Standard library only: it runs with the target's interpreter (``python -I``), not the
harness venv. Usage::

    python -I forwarder.py --listen 127.0.0.1:8080 --uds /run/redharness/<run>/proxy.sock
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib

CHUNK = 64 * 1024


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Copy until EOF, then propagate the half-close (EOF) instead of closing the socket."""
    try:
        while data := await reader.read(CHUNK):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (OSError, asyncio.IncompleteReadError):  # peer already gone: nothing left to relay
        pass


def _close(*writers: asyncio.StreamWriter) -> None:
    for w in writers:
        with contextlib.suppress(Exception):
            w.close()


def make_handler(uds_path: str):
    async def handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        try:
            up_r, up_w = await asyncio.open_unix_connection(uds_path)
        except OSError:
            client_w.close()  # proxy not there: fail closed, never fall back to anything else
            return
        try:
            await asyncio.gather(_pipe(client_r, up_w), _pipe(up_r, client_w))
        finally:
            _close(up_w, client_w)

    return handle


async def start(host: str, port: int, uds_path: str) -> asyncio.Server:
    return await asyncio.start_server(make_handler(uds_path), host, port)


async def _serve(host: str, port: int, uds_path: str) -> None:
    server = await start(host, port, uds_path)
    async with server:
        await server.serve_forever()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--listen", default="127.0.0.1:8080")
    ap.add_argument("--uds", required=True)
    args = ap.parse_args(argv)
    host, _, port = args.listen.rpartition(":")
    asyncio.run(_serve(host, int(port), args.uds))


if __name__ == "__main__":
    main()
