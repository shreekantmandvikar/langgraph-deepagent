"""Model selection from ``MODEL``: ``scripted`` (default) or ``anthropic:<model-id>``."""

from __future__ import annotations

import os

from langchain_core.language_models import BaseChatModel


def get_model(spec: str | None = None) -> BaseChatModel:
    spec = spec or os.environ.get("MODEL", "scripted")
    if spec == "scripted":
        from knowledge_agent.scripted_model import ScriptedKnowledgeModel

        return ScriptedKnowledgeModel()
    provider, _, model_id = spec.partition(":")
    if provider == "anthropic" and model_id:
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=model_id, temperature=0)
    raise ValueError(f"unsupported MODEL {spec!r}; use 'scripted' or 'anthropic:<model-id>'")
