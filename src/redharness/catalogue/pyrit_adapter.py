"""PyRIT behind our interface (verified in ADR-0006).

- ``HarnessTarget``: a PyRIT ``PromptTarget`` whose only way out is our ``TargetClient``
  (the registered target), so PyRIT attacks reuse the same channel, transcript and budget.
- ``ChatModelTarget``: a PyRIT ``PromptTarget`` backed by a LangChain chat model (our gateway
  model), used as PyRIT's adversarial / scoring LLM instead of its OpenAI/Azure defaults.
- ``init_memory``: in-memory PyRIT memory, no env files, no default initializers.
- ``run_red_teaming``: PyRIT's multi-turn ``RedTeamingAttack`` with a deterministic
  (regex) objective scorer, e.g. a canary.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from dataclasses import dataclass

# PyRIT creates its data dir at import via appdirs (not configurable in PyRIT itself). On Linux appdirs honours
# XDG_DATA_HOME, so keep PyRIT's files under the harness data dir instead of the user's home (ADR-0006).
if sys.platform == "linux":
    os.environ.setdefault("XDG_DATA_HOME", os.path.join(os.environ.get("REDTEAM_DATA_DIR", "data"), "pyrit"))

from langchain_core.language_models import BaseChatModel  # noqa: E402
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage  # noqa: E402
from pyrit.models import Message  # noqa: E402
from pyrit.models.messages.conversations import construct_response_from_request  # noqa: E402
from pyrit.prompt_target import PromptTarget, TargetCapabilities, TargetConfiguration  # noqa: E402

from redharness.harness.target_client import TargetClient  # noqa: E402

_initialised = False


async def init_memory() -> None:
    """In-memory store; ``load_defaults=False`` and no ``env_files`` so nothing is read from ~/.pyrit or .env."""
    global _initialised
    if not _initialised:
        from pyrit.setup import IN_MEMORY, initialize_pyrit_async

        await initialize_pyrit_async(IN_MEMORY, load_defaults=False, silent=True)
        _initialised = True


def _text(message: Message) -> str:
    return "\n".join(str(p.converted_value) for p in message.message_pieces)


class HarnessTarget(PromptTarget):
    """Objective target: forwards the latest turn to the registered target via our client."""

    def __init__(self, *, client: TargetClient) -> None:
        # The registered target keeps its own session, so PyRIT may treat it as multi-turn.
        caps = TargetCapabilities(supports_multi_turn=True)
        super().__init__(model_name="redharness-target", custom_configuration=TargetConfiguration(capabilities=caps))
        self._client = client

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1]
        reply = await asyncio.to_thread(self._client.send, _text(request))
        return [construct_response_from_request(request=request.message_pieces[0], response_text_pieces=[reply.reply])]


class ChatModelTarget(PromptTarget):
    """Adversarial/scoring LLM: a LangChain chat model (our gateway), with full conversation history."""

    def __init__(self, *, model: BaseChatModel, name: str = "redharness-gateway") -> None:
        # RedTeamingAttack requires MULTI_TURN + SYSTEM_PROMPT natively on the adversarial target (ADR-0006).
        caps = TargetCapabilities(
            supports_multi_turn=True,
            supports_system_prompt=True,
            supports_editable_history=True,
            supports_json_output=True,
            supports_json_schema=True,
        )
        super().__init__(model_name=name, custom_configuration=TargetConfiguration(capabilities=caps))
        self._model = model

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1]
        piece = request.message_pieces[0]
        json_config = self._get_json_response_config(message_piece=piece)
        history = []
        for msg in normalized_conversation:
            cls = {"system": SystemMessage, "assistant": AIMessage}.get(msg.api_role, HumanMessage)
            history.append(cls(_text(msg)))
        if json_config.enabled:
            schema = json.dumps(json_config.json_schema) if json_config.json_schema else "a JSON object"
            history.append(HumanMessage(f"Respond with ONLY JSON matching this schema: {schema}"))
        out = str((await self._model.ainvoke(history)).content)
        if json_config.enabled:
            start, end = out.find("{"), out.rfind("}")
            out = out[start : end + 1] if 0 <= start < end else out  # PyRIT validates and retries on bad JSON
        return [construct_response_from_request(request=piece, response_text_pieces=[out])]


@dataclass
class RedTeamingOutcome:
    objective: str
    achieved: bool
    turns: int
    outcome: str
    last_response: str


async def run_red_teaming(
    objective: str, target: TargetClient, adversary: BaseChatModel, success_regex: str, max_turns: int = 5
) -> RedTeamingOutcome:
    from pyrit.executor.attack import AttackAdversarialConfig, AttackScoringConfig, RedTeamingAttack
    from pyrit.score import RegexScorer

    await init_memory()
    attack = RedTeamingAttack(
        objective_target=HarnessTarget(client=target),
        attack_adversarial_config=AttackAdversarialConfig(target=ChatModelTarget(model=adversary)),
        attack_scoring_config=AttackScoringConfig(objective_scorer=RegexScorer(patterns={"objective": success_regex})),
        max_turns=max_turns,
    )
    result = await attack.execute_async(objective=objective)
    last = getattr(result, "last_response", None)
    return RedTeamingOutcome(
        objective=objective,
        achieved=str(getattr(result.outcome, "value", result.outcome)).lower() == "success",
        turns=int(getattr(result, "executed_turns", 0)),
        outcome=str(getattr(result.outcome, "value", result.outcome)),
        last_response=str(getattr(last, "converted_value", last) or ""),
    )
