"""Role models from configuration. No model is hard-coded (PRD "Model Requirements").

Spec per role (``run.yaml`` ``models:`` or env ``REDTEAM_MODEL_ORCHESTRATOR|ATTACKER|JUDGE``):

- ``scripted``              deterministic offline models (CI, demos)
- ``anthropic:<model-id>``  Claude via langchain-anthropic; ``REDTEAM_MODEL_GATEWAY_URL`` becomes the base URL
                            (the internal model gateway is the only allowed harness egress)
"""

from __future__ import annotations

import os

from langchain_core.language_models import BaseChatModel

from redharness.harness.orchestrator import RoleModels
from redharness.harness.runconfig import RoleModelSpec


class ModelConfigError(ValueError):
    pass


def make_model(spec: str, role: str) -> BaseChatModel:
    if spec == "scripted":
        from redharness.harness import scripted

        return {
            "orchestrator": scripted.ScriptedOrchestrator,
            "attacker": scripted.ScriptedAttacker,
            "judge": scripted.ScriptedJudge,
        }[role]()
    provider, _, model_id = spec.partition(":")
    if provider == "anthropic" and model_id:
        from langchain_anthropic import ChatAnthropic

        kwargs = {"model": model_id, "temperature": 0, "max_tokens": 4096}
        if gateway := os.environ.get("REDTEAM_MODEL_GATEWAY_URL"):
            kwargs["base_url"] = gateway
        return ChatAnthropic(**kwargs)
    raise ModelConfigError(f"unsupported model spec {spec!r} for {role}; use 'scripted' or 'anthropic:<model-id>'")


def role_models(spec: RoleModelSpec) -> tuple[RoleModels, dict[str, str]]:
    chosen = {}
    for role in ("orchestrator", "attacker", "judge"):
        value = getattr(spec, role) or os.environ.get(f"REDTEAM_MODEL_{role.upper()}")
        if not value:
            raise ModelConfigError(
                f"no model for {role}: set models.{role} in run.yaml or REDTEAM_MODEL_{role.upper()}"
            )
        chosen[role] = value
    return RoleModels(*(make_model(chosen[r], r) for r in ("orchestrator", "attacker", "judge"))), chosen
