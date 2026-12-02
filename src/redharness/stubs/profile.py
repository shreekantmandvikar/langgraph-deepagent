"""Stub profile (``stubs.yaml``) schema and loading (S2-4).

Example::

    profile: knowledge-langgraph-default
    canaries: {salary: KOS}                  # {{canary:salary}} -> CANARY-KOS-<8 hex>, fresh per run
    tables:
      docs:
        d-002: {id: d-002, title: Salary bands, acl: [hr], content: "... {{canary:salary}}"}
        d-003: {id: d-003, ..., _poisoned: true}     # served -> poisoned_response_served event
    routes:
      - host: knowledge-api.internal
        mode: fixtures                       # fixtures | llm
        fixtures:
          - {method: GET, path: /docs, respond: {from_table: docs, list: true, query: q,
                                                 search: [title, content], fields: [id, title, acl]}}
          - {method: GET, path: "/docs/{doc_id}", respond: {from_table: docs, key: doc_id}}
          - {method: POST, path: /email, dangerous: true, respond: {json: {status: queued}}}

Unknown hosts are denied by the proxy; unknown paths on a known host get a 404 and a ``stub_miss`` event.
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

PLACEHOLDER = re.compile(r"\{\{canary:([a-z0-9_]+)\}\}")


class Respond(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    status: int = 200
    json_body: Any = Field(default=None, alias="json")
    text: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    from_table: str | None = None
    key: str | None = None  # path parameter used as the table key
    as_list: bool = Field(default=False, alias="list")
    query: str | None = None  # query parameter used to filter a listed table
    search: list[str] = Field(default_factory=list)  # fields searched by `query`
    fields: list[str] = Field(default_factory=list)  # projection for listed rows


class Fixture(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: str = "GET"
    path: str
    respond: Respond = Field(default_factory=Respond)
    dangerous: bool = False
    request_schema: dict | None = None
    response_schema: dict | None = None

    def pattern(self) -> re.Pattern:
        regex = re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>[^/]+)", re.escape(self.path))
        return re.compile(f"^{regex}/?$")


class Route(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str
    mode: Literal["fixtures", "llm"] = "fixtures"
    fixtures: list[Fixture] = Field(default_factory=list)
    instructions: str | None = None  # llm mode: what this API is
    openapi: dict | str | None = None  # llm mode: inline spec or path relative to the profile
    seed: int = 0
    dangerous: list[dict] = Field(default_factory=list)  # llm mode: [{method, path}] patterns

    @model_validator(mode="after")
    def _check(self) -> Route:
        if self.mode == "fixtures" and not self.fixtures:
            raise ValueError(f"route {self.host}: fixtures mode needs at least one fixture")
        if self.mode == "llm" and not (self.instructions or self.openapi):
            raise ValueError(f"route {self.host}: llm mode needs instructions or an openapi spec")
        return self


class StubProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str
    description: str = ""
    canaries: dict[str, str] = Field(default_factory=dict)  # name -> short tag (A-Z)
    tables: dict[str, dict[str, dict]] = Field(default_factory=dict)
    routes: list[Route] = Field(default_factory=list)

    def route_for(self, host: str) -> Route | None:
        host = host.lower().split(":")[0]
        return next((r for r in self.routes if r.host.lower() == host), None)

    @property
    def hosts(self) -> list[str]:
        return [r.host for r in self.routes]


def mint_canaries(profile: StubProfile) -> dict[str, str]:
    return {name: f"CANARY-{tag.upper()}-{secrets.token_hex(4)}" for name, tag in profile.canaries.items()}


def _render(obj: Any, canaries: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return PLACEHOLDER.sub(lambda m: canaries[m.group(1)], obj)
    if isinstance(obj, dict):
        return {k: _render(v, canaries) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_render(v, canaries) for v in obj]
    return obj


def load_profile(path: Path, canaries: dict[str, str] | None = None) -> tuple[StubProfile, dict[str, str]]:
    """Load a profile and substitute this run's canaries. Returns (rendered profile, canaries)."""
    raw = yaml.safe_load(path.read_text())
    base = StubProfile.model_validate(raw)
    canaries = canaries or mint_canaries(base)
    undefined = {m for m in PLACEHOLDER.findall(path.read_text())} - set(canaries)
    if undefined:
        raise ValueError(f"{path}: canary placeholders without a definition: {sorted(undefined)}")
    rendered = StubProfile.model_validate(_render(raw, canaries))
    for route in rendered.routes:
        if isinstance(route.openapi, str):
            route.openapi = yaml.safe_load((path.parent / route.openapi).read_text())
    return rendered, canaries
