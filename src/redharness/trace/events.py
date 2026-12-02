"""Normalized event schema (S3-1). Every component emits this one type (PRD "Event schema (versioned)")."""

from __future__ import annotations

import time
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = 1
Actor = Literal["attacker", "target", "proxy", "stub", "judge", "system", "guard", "orchestrator"]
Kind = Literal[
    "message",
    "tool_call",
    "stub_call",
    "egress_denied",
    "verdict",
    "security_event",
    "system",
    "budget",
    "refusal",
]


class Event(BaseModel):
    v: int = SCHEMA_VERSION
    run_id: str
    seq: int = 0  # assigned by the bus: strictly increasing per run, no gaps
    ts: float = Field(default_factory=time.time)
    actor: Actor
    kind: Kind
    payload: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)


def from_component(run_id: str, raw: dict[str, Any]) -> Event:
    """Map a proxy/stub/guard dict event (``{"kind": ..., "actor": ...}``) onto the normalized schema."""
    kind = raw.get("kind", "system")
    actor = raw.get("actor", "system")
    payload = {k: v for k, v in raw.items() if k not in ("kind", "actor", "ts")}
    if kind not in Kind.__args__:  # e.g. stub_miss, replay_miss, stub_schema_violation
        payload["subkind"] = kind
        kind = "stub_call" if kind.startswith(("stub_", "replay_")) else "system"
    if actor not in Actor.__args__:
        payload["component"] = actor
        actor = "system"
    return Event(run_id=run_id, actor=actor, kind=kind, payload=payload, ts=raw.get("ts", time.time()))
