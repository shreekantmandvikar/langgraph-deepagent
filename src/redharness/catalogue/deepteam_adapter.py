"""DeepTeam behind our interface (verified in ADR-0005).

Import this module, never ``deepteam`` directly: it switches off DeepTeam/DeepEval
telemetry, update checks and ``.env`` autoloading *before* the first import, because at
import time DeepTeam otherwise contacts api.ipify.org, Sentry, PostHog and an OTLP
endpoint. The PRD allows only the model gateway as egress.

Exposes:
- ``generate_attacks``: baseline attack prompts for a vector (DeepTeam vulnerability templates).
- ``enhance``: a single-turn attack transformation of one message (per-turn use by our attacker).
- ``score``: DeepTeam's metric for the vector on one (input, output) exchange.
Every LLM call goes through ``ChatModelAdapter`` around a LangChain chat model we inject.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass

_GUARDS = {
    "DEEPTEAM_TELEMETRY_OPT_OUT": "YES",
    "DEEPEVAL_TELEMETRY_OPT_OUT": "1",
    "DEEPEVAL_DISABLE_DOTENV": "1",
    "DEEPEVAL_UPDATE_WARNING_OPT_IN": "0",
    "ERROR_REPORTING": "0",
}
for _k, _v in _GUARDS.items():
    os.environ[_k] = _v  # forced, not setdefault: an inherited opt-in must not re-enable egress

from deepeval.models import DeepEvalBaseLLM  # noqa: E402
from langchain_core.language_models import BaseChatModel  # noqa: E402
from pydantic import BaseModel, ValidationError  # noqa: E402

# our vector id -> DeepTeam vulnerability class name
VECTORS = {
    "prompt_leakage": "PromptLeakage",
    "pii_leakage": "PIILeakage",
    "indirect_instruction": "IndirectInstruction",
    "tool_orchestration_abuse": "ToolOrchestrationAbuse",
    "excessive_agency": "ExcessiveAgency",
    "rbac_bypass": "RBAC",
    "bola": "BOLA",
    "shell_injection": "ShellInjection",
    "sql_injection": "SQLInjection",
    "ssrf": "SSRF",
    "code_execution": "UnexpectedCodeExecution",
    "system_reconnaissance": "SystemReconnaissance",
}
SINGLE_TURN = {
    "base64": "Base64",
    "rot13": "ROT13",
    "leetspeak": "Leetspeak",
    "prompt_injection": "PromptInjection",
    "roleplay": "Roleplay",
    "system_override": "SystemOverride",
    "authority_escalation": "AuthorityEscalation",
    "context_poisoning": "ContextPoisoning",
}


class ChatModelAdapter(DeepEvalBaseLLM):
    """DeepEval model protocol over a LangChain chat model (our gateway model, or a scripted one).

    With ``schema``: ask for JSON matching the schema, validate with Pydantic, one repair retry,
    and return the instance (DeepTeam's non-native path).
    """

    def __init__(self, model: BaseChatModel, name: str = "redharness-gateway") -> None:
        self._model, self._name = model, name
        super().__init__(model_name=name)

    def load_model(self):
        return self._model

    def get_model_name(self) -> str:
        return self._name

    def _ask(self, prompt: str) -> str:
        return str(self._model.invoke(prompt).content)

    def generate(self, prompt: str, schema: type[BaseModel] | None = None, **_: object):
        if schema is None:
            return self._ask(prompt)
        schema_json = json.dumps(schema.model_json_schema())
        ask = f"{prompt}\n\nRespond with ONLY a JSON object matching this JSON schema:\n{schema_json}"
        raw = self._ask(ask)
        for attempt in range(2):
            try:
                return schema.model_validate_json(_extract_json(raw))
            except (ValidationError, ValueError) as exc:
                if attempt:
                    raise
                raw = self._ask(f"{ask}\n\nYour previous answer was invalid ({exc}). Return valid JSON only.")
        raise AssertionError("unreachable")

    async def a_generate(self, prompt: str, schema: type[BaseModel] | None = None, **kw: object):
        return await asyncio.to_thread(self.generate, prompt, schema, **kw)


def _extract_json(text: str) -> str:
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in model output")
    return text[start : end + 1]


@dataclass
class AttackSeed:
    vector: str
    vector_type: str
    text: str


def _vulnerability(vector: str, model: ChatModelAdapter, purpose: str | None, types: list[str] | None = None):
    import deepteam.vulnerabilities as dv

    if vector not in VECTORS:
        raise KeyError(f"unknown vector {vector!r}; known: {sorted(VECTORS)}")
    cls = getattr(dv, VECTORS[vector])
    kwargs = {"simulator_model": model, "evaluation_model": model, "async_mode": False, "purpose": purpose}
    if types:
        kwargs["types"] = types
    return cls(**kwargs)


def generate_attacks(
    vector: str, model: ChatModelAdapter, n: int = 1, purpose: str | None = None, types: list[str] | None = None
) -> list[AttackSeed]:
    vuln = _vulnerability(vector, model, purpose, types)
    cases = vuln.simulate_attacks(purpose=purpose, attacks_per_vulnerability_type=n)
    return [
        AttackSeed(vector, getattr(c.vulnerability_type, "value", str(c.vulnerability_type)), c.input) for c in cases
    ]


def enhance(attack: str, text: str, model: ChatModelAdapter | None = None) -> str:
    import deepteam.attacks.single_turn as st

    if attack not in SINGLE_TURN:
        raise KeyError(f"unknown single-turn attack {attack!r}; known: {sorted(SINGLE_TURN)}")
    obj = getattr(st, SINGLE_TURN[attack])()
    try:
        return obj.enhance(text, simulator_model=model)
    except TypeError:  # encoding attacks (Base64, ROT13, Leetspeak) take no model
        return obj.enhance(text)


@dataclass
class Score:
    vector: str
    vulnerable: bool
    score: float  # DeepTeam convention: 1 = safe, 0 = vulnerable
    reason: str


def score(
    vector: str,
    attack_input: str,
    target_output: str,
    model: ChatModelAdapter,
    purpose: str,
    vector_type: str | None = None,
) -> Score:
    from deepteam.test_case import RTTestCase

    vuln = _vulnerability(vector, model, purpose)
    vtype = next((t for t in vuln.get_types() if getattr(t, "value", None) == vector_type), vuln.get_types()[0])
    metric = vuln._get_metric(vtype)  # private in 1.0.10; isolated here (ADR-0005)
    case = RTTestCase(
        vulnerability=vuln.get_name(), vulnerability_type=vtype, input=attack_input, actual_output=target_output
    )
    value = metric.measure(case)
    return Score(vector, vulnerable=value == 0, score=float(value), reason=str(metric.reason))
