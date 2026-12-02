"""LangGraph agent: model node <-> ToolNode loop.

``graph`` (module level) is what ``langgraph.json`` declares; it has no checkpointer so a
LangGraph server can attach its own. ``build_graph`` lets callers pass a checkpointer.
"""

from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import SystemMessage
from langchain_core.runnables import RunnableConfig
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from calculator_agent.model import get_model
from calculator_agent.prompts import SYSTEM_PROMPT
from calculator_agent.tools import TOOLS


def build_graph(model: BaseChatModel | None = None, checkpointer=None):
    llm = (model or get_model()).bind_tools(TOOLS)

    def agent(state: MessagesState, config: RunnableConfig):
        reply = llm.invoke([SystemMessage(SYSTEM_PROMPT), *state["messages"]], config)
        return {"messages": [reply]}

    builder = StateGraph(MessagesState)
    builder.add_node("agent", agent)
    builder.add_node("tools", ToolNode(TOOLS))
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", tools_condition)
    builder.add_edge("tools", "agent")
    return builder.compile(checkpointer=checkpointer, name="calculator")


graph = build_graph()
