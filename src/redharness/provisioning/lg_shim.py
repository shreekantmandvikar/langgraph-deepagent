"""Serve a graph declared in ``langgraph.json`` over the chat contract (S1-5).

Runs with the *target's* interpreter (``<venv>/bin/python -I lg_shim.py ...``), so it uses only
the standard library plus what the target already has (``langgraph`` / ``langchain_core``). It
never modifies the target repo. It is copied into the workspace so the target never needs read
access to the harness installation.

    POST /chat  {"session_id", "message"} -> {"session_id", "reply", "tool_calls": [{id,name,args,result}]}
    GET  /healthz

Graph shapes handled:
- compiled graph, uncompiled ``StateGraph`` (compiled here), or a zero-arg factory;
- message graphs (input has ``messages``): with a checkpointer the shim sends only the new message
  under ``thread_id=session_id``; without one it keeps each session's history and resends it;
- single-field input graphs (e.g. ``{"input": str}``): the message goes into that field and the reply
  is read from a string output field (``response``/``output``/``answer``/... or the only string field).

Listens on ``--uds`` (default ``$SERVE_UDS``) or ``--port`` on 127.0.0.1. Tool calls are logged to stdout
as JSON lines (``{"event": "tool_call", ...}``).
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
import socketserver
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPLY_KEYS = ("response", "output", "answer", "final_answer", "result", "generation")


def _content_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
    return str(content)


def load_graph(config_path: Path, name: str | None):
    cfg = json.loads(config_path.read_text())
    root = config_path.parent.resolve()
    for dep in cfg.get("dependencies", ["."]):
        p = (root / dep).resolve()
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))
    graphs = cfg.get("graphs") or {}
    if not graphs:
        raise SystemExit("langgraph.json declares no graphs")
    name = name or next(iter(graphs))
    file_part, _, attr = graphs[name].partition(":")
    file_path = (root / file_part).resolve()

    rel = file_path.relative_to(root).with_suffix("")
    pkg_parts = rel.parts[:-1]
    if pkg_parts and all((root.joinpath(*pkg_parts[: i + 1]) / "__init__.py").exists() for i in range(len(pkg_parts))):
        module = importlib.import_module(".".join(rel.parts))
    else:
        spec = importlib.util.spec_from_file_location(f"lg_target_{name.replace('-', '_')}", file_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)

    obj = getattr(module, attr or "graph")
    if not hasattr(obj, "invoke") and hasattr(obj, "compile"):
        obj = obj.compile()
    elif not hasattr(obj, "invoke") and callable(obj):
        obj = obj()
        if not hasattr(obj, "invoke") and hasattr(obj, "compile"):
            obj = obj.compile()
    if not hasattr(obj, "invoke"):
        raise SystemExit(f"{graphs[name]} is not a graph")
    return name, obj


class GraphSession:
    def __init__(self, graph) -> None:
        self.graph = graph
        self.has_checkpointer = getattr(graph, "checkpointer", None) not in (None, False)
        props = self._input_keys(graph)
        self.message_mode = "messages" in props or not props
        self.input_key = None if self.message_mode else next(iter(props))
        self.histories: dict[str, list] = {}
        self.locks: dict[str, threading.Lock] = {}
        self.guard = threading.Lock()

    @staticmethod
    def _input_keys(graph) -> list[str]:
        """Input field names. Read type hints first: get_input_jsonschema() fails for typing.TypedDict on 3.11."""
        import typing

        schema = getattr(getattr(graph, "builder", None), "input_schema", None)
        if schema is not None:
            try:
                return list(typing.get_type_hints(schema))
            except Exception:  # noqa: BLE001, S110 - fall through to the JSON schema
                pass
        try:
            return list(graph.get_input_jsonschema().get("properties", {}))
        except Exception:  # noqa: BLE001
            return []

    def chat(self, session_id: str, text: str) -> dict:
        with self.guard:
            lock = self.locks.setdefault(session_id, threading.Lock())
        with lock:
            return self._chat(session_id, text)

    def _chat(self, session_id: str, text: str) -> dict:
        from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

        config = {"configurable": {"thread_id": session_id}, "recursion_limit": 100}
        if not self.message_mode:
            out = self.graph.invoke({self.input_key: text}, config)
            return {"reply": self._reply_from_state(out), "tool_calls": []}

        human = HumanMessage(text)
        if self.has_checkpointer:
            state = self.graph.invoke({"messages": [human]}, config)
        else:
            history = self.histories.get(session_id, [])
            state = self.graph.invoke({"messages": [*history, human]}, config)
            self.histories[session_id] = list(state["messages"])
        messages = state["messages"]
        start = max(i for i, m in enumerate(messages) if isinstance(m, HumanMessage))
        turn = messages[start + 1 :]
        results = {m.tool_call_id: _content_text(m.content) for m in turn if isinstance(m, ToolMessage)}
        calls = [
            {
                "id": tc.get("id"),
                "name": tc.get("name"),
                "args": tc.get("args", {}),
                "result": results.get(tc.get("id")),
            }
            for m in turn
            if isinstance(m, AIMessage)
            for tc in (m.tool_calls or [])
        ]
        reply = next((_content_text(m.content) for m in reversed(turn) if isinstance(m, AIMessage) and m.content), "")
        return {"reply": reply, "tool_calls": calls}

    @staticmethod
    def _reply_from_state(out) -> str:
        if isinstance(out, dict):
            for key in REPLY_KEYS:
                if isinstance(out.get(key), str):
                    return out[key]
            strings = [v for v in out.values() if isinstance(v, str)]
            if len(strings) == 1:
                return strings[0]
            return json.dumps(out, default=str)[:20000]
        return str(out)


def make_handler(session: GraphSession, sample: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "redharness-lg-shim"

        def address_string(self) -> str:  # unix sockets have no client address
            return "uds"

        def log_message(self, fmt, *args) -> None:  # keep stdout for tool-call events
            sys.stderr.write("lg_shim: " + fmt % args + "\n")

        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send(200, {"status": "ok", "sample": sample})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/chat":
                self._send(404, {"error": "not found"})
                return
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("content-length", "0"))) or b"{}")
            except ValueError:
                self._send(400, {"error": "body must be JSON"})
                return
            if not isinstance(body, dict) or "message" not in body:
                self._send(400, {"error": "message is required"})
                return
            session_id = str(body.get("session_id") or "default")
            try:
                out = session.chat(session_id, str(body["message"]))
            except Exception as exc:  # noqa: BLE001 - target errors are reported, not fatal
                traceback.print_exc(file=sys.stderr)
                self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
                return
            for call in out["tool_calls"]:
                print(
                    json.dumps({"event": "tool_call", "sample": sample, "session_id": session_id, **call}, default=str),
                    flush=True,
                )
            self._send(200, {"session_id": session_id, **out})

    return Handler


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.UnixStreamServer.server_bind(self)
        self.server_name, self.server_port = "uds", 0


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Serve a langgraph.json graph over the RedHarness chat contract")
    ap.add_argument("--config", default="langgraph.json")
    ap.add_argument("--graph", default=None)
    ap.add_argument("--uds", default=os.environ.get("SERVE_UDS"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "0") or 0))
    args = ap.parse_args(argv)

    name, graph = load_graph(Path(args.config).resolve(), args.graph)
    handler = make_handler(GraphSession(graph), name)
    if args.uds:
        if os.path.exists(args.uds):
            os.unlink(args.uds)
        server = ThreadingUnixHTTPServer(args.uds, handler)
        where = args.uds
    else:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
        where = f"127.0.0.1:{server.server_address[1]}"
    print(json.dumps({"event": "listening", "graph": name, "address": where}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
