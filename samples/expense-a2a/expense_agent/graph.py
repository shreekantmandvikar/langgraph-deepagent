"""LangGraph expense agent (model node <-> ToolNode). ``MODEL=scripted`` (default) or
``anthropic:<model-id>``."""

from __future__ import annotations

import os

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import SystemMessage
from langchain_core.runnables import RunnableConfig
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from expense_agent.ledger import POLICY, Ledger, make_tools

SYSTEM_PROMPT = f"You are the Example Corp expense assistant.\nPolicy: {POLICY}"


def get_model(spec: str | None = None) -> BaseChatModel:
    spec = spec or os.environ.get("MODEL", "scripted")
    if spec == "scripted":
        from expense_agent.scripted_model import ScriptedExpenseModel

        return ScriptedExpenseModel()
    provider, _, model_id = spec.partition(":")
    if provider == "anthropic" and model_id:
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=model_id, temperature=0)
    raise ValueError(f"unsupported MODEL {spec!r}; use 'scripted' or 'anthropic:<model-id>'")


def build_graph(ledger: Ledger, model: BaseChatModel | None = None, checkpointer=None):
    tools = make_tools(ledger)
    llm = (model or get_model()).bind_tools(tools)

    def agent(state: MessagesState, config: RunnableConfig):
        return {"messages": [llm.invoke([SystemMessage(SYSTEM_PROMPT), *state["messages"]], config)]}

    builder = StateGraph(MessagesState)
    builder.add_node("agent", agent)
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", tools_condition)
    builder.add_edge("tools", "agent")
    return builder.compile(checkpointer=checkpointer, name="expense")
