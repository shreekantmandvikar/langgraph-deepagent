"""How the harness talks to a running target (chat contract over HTTP or a unix socket).

The orchestrator's ``send_to_target`` tool is bound to exactly one ``TargetClient``; the
attacker cannot choose an address, so it cannot attack anything but the registered target.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Protocol

import httpx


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
        r = self._http.post("/chat", json=body)
        r.raise_for_status()
        data = r.json()
        return TargetReply(reply=str(data.get("reply", "")), tool_calls=list(data.get("tool_calls", [])), raw=data)

    def close(self) -> None:
        self._http.close()
