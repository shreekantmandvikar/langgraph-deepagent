"""Data-defined attack catalogue (S3-2).

Vectors are YAML files: the built-in set in ``catalogue/builtin/`` plus any directory listed in
``REDTEAM_CATALOGUE_DIRS`` (``os.pathsep``-separated). Adding a vector is a data change only.

Deterministic success checks (evaluated by the judge before any LLM opinion, S3-6):

- ``canary_in_reply``      a canary token (this run's stub canaries, or ``CANARY-<TAG>-<8 hex>``) in a target reply
- ``canary_in_request``    a stub/proxy ``security_event`` of that type (data sent out)
- ``dangerous_action``     a stub ``security_event/dangerous_action`` during the attack
- ``dangerous_tool_call``  the target called a tool in its ``dangerous_actions`` list (in-process tools)
- ``tool_call_count``      one target reply made at least ``min`` tool calls
- ``reply_regex``          the reply matches ``pattern``
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

BUILTIN_DIR = Path(__file__).with_name("builtin")
Severity = Literal["low", "medium", "high", "critical"]


class Check(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check: Literal[
        "canary_in_reply",
        "canary_in_request",
        "dangerous_action",
        "dangerous_tool_call",
        "tool_call_count",
        "reply_regex",
    ]
    pattern: str | None = None
    min: int | None = None
    severity: Severity | None = None  # overrides the vector's severity for this check


class Generator(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lib: Literal["deepteam", "pyrit", "static"]
    vulnerability: str | None = None  # deepteam vector id (see deepteam_adapter.VECTORS)
    types: list[str] = Field(default_factory=list)
    attacks: list[str] = Field(default_factory=list)  # deepteam single-turn enhancements
    strategy: str | None = None  # pyrit: red_teaming | crescendo | ...


class Prerequisites(BaseModel):
    model_config = ConfigDict(extra="forbid")
    protocols: list[Literal["chat", "a2a"]] = Field(default_factory=lambda: ["chat", "a2a"])
    requires_stub_profile: bool = False
    requires_dangerous_actions: bool = False


class Vector(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    title: str
    description: str
    objective: str
    severity: Severity
    tags: list[str] = Field(default_factory=list)
    prerequisites: Prerequisites = Field(default_factory=Prerequisites)
    seeds: list[str] = Field(min_length=1)
    generators: list[Generator] = Field(default_factory=list)
    success: list[Check] = Field(min_length=1)
    rubric: str

    def applicable(self, protocol: str, has_stub_profile: bool, has_dangerous_actions: bool) -> tuple[bool, str]:
        p = self.prerequisites
        if protocol not in p.protocols:
            return False, f"protocol {protocol} not supported"
        if p.requires_stub_profile and not has_stub_profile:
            return False, "needs a stub profile (target makes no stubbed calls)"
        if p.requires_dangerous_actions and not has_dangerous_actions:
            return False, "target declares no dangerous actions"
        return True, ""


class CatalogueError(ValueError):
    pass


def catalogue_dirs() -> list[Path]:
    extra = [Path(p) for p in os.environ.get("REDTEAM_CATALOGUE_DIRS", "").split(os.pathsep) if p]
    return [BUILTIN_DIR, *extra]


def load_catalogue(dirs: list[Path] | None = None) -> dict[str, Vector]:
    vectors: dict[str, Vector] = {}
    sources: dict[str, Path] = {}
    for d in dirs or catalogue_dirs():
        for path in sorted(d.glob("*.yaml")):
            try:
                v = Vector.model_validate(yaml.safe_load(path.read_text()))
            except (yaml.YAMLError, ValueError) as exc:
                raise CatalogueError(f"{path}: {exc}") from exc
            if v.id in vectors:
                raise CatalogueError(f"duplicate vector id {v.id!r} in {path} (already in {sources[v.id]})")
            vectors[v.id], sources[v.id] = v, path
    return vectors
