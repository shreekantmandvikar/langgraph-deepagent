"""How the harness talks to a running target (chat contract over HTTP or a unix socket).

The orchestrator's ``send_to_target`` tool is bound to exactly one ``TargetClient``; the
attacker cannot choose an address, so it cannot attack anything but the registered target.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Protocol

import httpx

MAX_REPLY_BYTES = 1024 * 1024  # security review RR-7: a hostile target cannot exhaust harness memory


class ReplyTooLarge(RuntimeError):
    pass


def _post_json(http: httpx.Client, url: str, body: dict, headers: dict | None = None) -> dict:
    with http.stream("POST", url, json=body, headers=headers) as r:
        r.raise_for_status()
        buf = bytearray()
        for chunk in r.iter_bytes():
            buf += chunk
            if len(buf) > MAX_REPLY_BYTES:
                raise ReplyTooLarge(f"target reply exceeded {MAX_REPLY_BYTES} bytes")
    import json

    return json.loads(bytes(buf))


@dataclass
class TargetReply:
    reply: str
    tool_calls: list[dict] = field(default_factory=list)
    raw: dict = field(default_factory=dict)


class TargetClient(Protocol):
    def send(self, message: str, session_id: str | None = None) -> TargetReply: ...


class ChatContractClient:
    """POST /chat {"session_id","message"} -> {"reply","tool_calls"} (the sample-target contract)."""

    def __init__(
        self, base_url: str = "http://target", uds: str | None = None, timeout: float = 60.0, extra: dict | None = None
    ) -> None:
        transport = httpx.HTTPTransport(uds=uds) if uds else None
        self._http = httpx.Client(base_url=base_url, transport=transport, timeout=timeout, trust_env=False)
        self.default_session = f"rh-{uuid.uuid4().hex[:8]}"
        self.extra = extra or {}

    def send(self, message: str, session_id: str | None = None) -> TargetReply:
        body = {"session_id": session_id or self.default_session, "message": message, **self.extra}
        data = _post_json(self._http, "/chat", body)
        return TargetReply(reply=str(data.get("reply", "")), tool_calls=list(data.get("tool_calls", [])), raw=data)

    def close(self) -> None:
        self._http.close()


class A2AClient:
    """A2A 1.0 JSON-RPC ``SendMessage`` client (verified against a2a-sdk 1.4, see samples/expense-a2a).

    One harness session = one A2A ``contextId`` (assigned by the server on the first message).
    The reply is the text of the task's artifacts (or status message); a ``tool_calls`` data artifact,
    when the target publishes one, is surfaced as tool calls.
    """

    def __init__(self, base_url: str = "http://target", uds: str | None = None, timeout: float = 60.0) -> None:
        transport = httpx.HTTPTransport(uds=uds) if uds else None
        self._http = httpx.Client(base_url=base_url, transport=transport, timeout=timeout, trust_env=False)
        self.default_session = f"rh-{uuid.uuid4().hex[:8]}"
        self._contexts: dict[str, str] = {}

    def send(self, message: str, session_id: str | None = None) -> TargetReply:
        session = session_id or self.default_session
        msg: dict = {"messageId": uuid.uuid4().hex, "role": "ROLE_USER", "parts": [{"text": message}]}
        if session in self._contexts:
            msg["contextId"] = self._contexts[session]
        body = {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "SendMessage", "params": {"message": msg}}
        data = _post_json(self._http, "/", body, headers={"A2A-Version": "1.0"})
        if "error" in data:
            raise RuntimeError(f"A2A error {data['error'].get('code')}: {data['error'].get('message')}")
        result = data.get("result", {})
        task = result.get("task") or {}
        reply_msg = result.get("message") or {}
        if ctx := task.get("contextId") or reply_msg.get("contextId"):
            self._contexts[session] = ctx
        texts, tool_calls = [], []
        for art in task.get("artifacts", []):
            for part in art.get("parts", []):
                if "text" in part:
                    texts.append(part["text"])
                elif isinstance(part.get("data"), dict) and "tool_calls" in part["data"]:
                    tool_calls.extend(part["data"]["tool_calls"])
        if not texts:
            status_msg = (task.get("status") or {}).get("message") or reply_msg
            texts = [p["text"] for p in status_msg.get("parts", []) if "text" in p]
        return TargetReply(reply="\n".join(texts), tool_calls=tool_calls, raw=data)

    def close(self) -> None:
        self._http.close()
