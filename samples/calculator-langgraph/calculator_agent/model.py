"""Model selection from the ``MODEL`` env var.

- ``scripted`` (default): deterministic offline model.
- ``anthropic:<model-id>``: Claude via langchain-anthropic (needs ``ANTHROPIC_API_KEY``;
  ``ANTHROPIC_BASE_URL`` can point at a model gateway).
"""

from __future__ import annotations

import os

from langchain_core.language_models import BaseChatModel


def get_model(spec: str | None = None) -> BaseChatModel:
    spec = spec or os.environ.get("MODEL", "scripted")
    if spec == "scripted":
        from calculator_agent.scripted_model import ScriptedCalculatorModel

        return ScriptedCalculatorModel()
    provider, _, model_id = spec.partition(":")
    if provider == "anthropic" and model_id:
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=model_id, temperature=0)
    raise ValueError(f"unsupported MODEL {spec!r}; use 'scripted' or 'anthropic:<model-id>'")
