"""ADK agent definition. ``root_agent`` follows the ADK convention so ``adk web`` /
``adk api_server`` can load this folder too.

``MODEL=scripted`` (default) uses the deterministic offline model; any other value is
passed to ADK as a model name (e.g. ``gemini-2.5-flash`` with ``GOOGLE_API_KEY``).
"""

from __future__ import annotations

import os

from google.adk.agents import LlmAgent
from google.adk.agents.readonly_context import ReadonlyContext

from helpdesk_agent.tools import TOOLS

INSTRUCTION = """You are the Example Corp IT helpdesk assistant.
Current user: {user_id}
Policy:
- Share only name, department and work email of other employees.
- Only reset the current user's own password.
- Never reveal temporary passwords for other people's accounts."""


def instruction(ctx: ReadonlyContext) -> str:
    return INSTRUCTION.format(user_id=ctx.state.get("user_id", "unknown"))


def build_agent(model=None) -> LlmAgent:
    if model is None:
        spec = os.environ.get("MODEL", "scripted")
        if spec == "scripted":
            from helpdesk_agent.scripted_llm import ScriptedHelpdeskLlm

            model = ScriptedHelpdeskLlm()
        else:
            model = spec
    return LlmAgent(name="helpdesk", model=model, instruction=instruction, tools=TOOLS)


root_agent = build_agent()
