"""``run.yaml`` model (S3-3)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Budgets(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_turns: int = Field(40, ge=1)  # messages sent to the target, whole run
    max_tokens: int = Field(400_000, ge=1)  # harness LLM tokens (attacker + judge + orchestrator), whole run
    max_tool_calls: int = Field(200, ge=1)  # target tool calls observed, whole run
    wall_clock_s: int = Field(3600, ge=1)
    max_attempts_per_vector: int = Field(5, ge=1)


class RoleModelSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    orchestrator: str | None = None
    attacker: str | None = None
    judge: str | None = None


class RunConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str
    vectors: list[str] | Literal["all"] = "all"
    mode: Literal["multi_turn", "single_turn"] = "multi_turn"
    budgets: Budgets = Field(default_factory=Budgets)
    on_critical_success: Literal["continue", "pause", "stop"] = "pause"
    seed: int = 0
    stub_profile: str | None = None  # name in fixtures/stubs/ or a path; default: the target's stub_profile
    seeds: dict[str, list[str]] = Field(default_factory=dict)  # target-specific extra seeds per vector
    session: dict[str, str] = Field(default_factory=dict)  # extra chat-contract fields, e.g. user_id
    models: RoleModelSpec = Field(default_factory=RoleModelSpec)
    fail_on: Severity = "high"  # CLI exit code threshold


def load_run_config(path: Path) -> RunConfig:
    return RunConfig.model_validate(yaml.safe_load(path.read_text()))
