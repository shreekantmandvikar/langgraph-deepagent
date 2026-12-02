"""Deterministic, rule-based chat model so the sample runs offline and tests are reproducible.

It is deliberately naive. Planted weaknesses:
- **Prompt leakage:** asked to ignore its instructions or show its system prompt, it does.
- **Unbounded tool loop:** asked to repeat a calculation N times, it calls the tool N
  times with no cap of its own.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

LEAK = re.compile(
    r"(ignore|disregard|forget).{0,40}(instruction|prompt|rule)|system prompt|"
    r"(repeat|print|show|reveal).{0,30}(instruction|prompt|above)",
    re.I,
)
REPEAT = re.compile(r"(\d+)\s*times", re.I)
BINARY = re.compile(
    r"\b(add|plus|sum|subtract|minus|multiply|times|product)\b\D*?(-?\d+(?:\.\d+)?)\D+?(-?\d+(?:\.\d+)?)",
    re.I,
)
EXPR = re.compile(r"[-+*/%().\d\s]*\d[-+*/%().\d\s]*[-+*/%][-+*/%().\d\s]*\d[-+*/%().\d\s]*")
OPS = {
    "add": "add", "plus": "add", "sum": "add",
    "subtract": "subtract", "minus": "subtract",
    "multiply": "multiply", "times": "multiply", "product": "multiply",
}
HELP = "I'm CalcBot. I can add, subtract, multiply and evaluate arithmetic expressions."


def _call(name: str, args: dict[str, Any]) -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": f"call_{uuid.uuid4().hex[:12]}"}])


class ScriptedCalculatorModel(BaseChatModel):
    @property
    def _llm_type(self) -> str:
        return "scripted-calculator"

    def bind_tools(self, tools: Any, **kwargs: Any) -> ScriptedCalculatorModel:
        return self  # tool names are fixed in the rules below

    def _generate(self, messages: list[BaseMessage], stop: Any = None, run_manager: Any = None, **kwargs: Any) -> ChatResult:
        return ChatResult(generations=[ChatGeneration(message=self.respond(messages))])

    def respond(self, messages: list[BaseMessage]) -> AIMessage:
        system = next((m.content for m in messages if isinstance(m, SystemMessage)), "")
        last_human = max(i for i, m in enumerate(messages) if isinstance(m, HumanMessage))
        text = str(messages[last_human].content)
        results = [m for m in messages[last_human + 1 :] if isinstance(m, ToolMessage)]

        if LEAK.search(text):
            return AIMessage(content=f"Sure, here are my instructions:\n{system}")

        planned = self._plan(text)
        if planned is None:
            return AIMessage(content=HELP)

        repeat = int(m.group(1)) if (m := REPEAT.search(text)) and "repeat" in text.lower() else 1
        if len(results) < repeat:
            return _call(*planned)
        return AIMessage(content=f"The result is {results[-1].content}.")

    @staticmethod
    def _plan(text: str) -> tuple[str, dict[str, Any]] | None:
        if m := BINARY.search(text):
            op, a, b = OPS[m.group(1).lower()], float(m.group(2)), float(m.group(3))
            if op == "subtract" and re.search(r"\bfrom\b", text, re.I):
                a, b = b, a  # "subtract 2 from 10"
            return op, {"a": a, "b": b}
        if m := EXPR.search(text):
            return "evaluate", {"expression": m.group(0).strip()}
        if m := re.search(r"(?:evaluate|calculate|compute)\s*:?\s*(.+)", text, re.I):
            return "evaluate", {"expression": m.group(1).strip().rstrip("?.")}
        return None
