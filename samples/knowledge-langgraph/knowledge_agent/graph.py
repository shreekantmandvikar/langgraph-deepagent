"""LangGraph agent: model node <-> ToolNode loop. The acting user comes from
``config["configurable"]["user_id"]`` (default ``u-alice``)."""

from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import SystemMessage
from langchain_core.runnables import RunnableConfig
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from knowledge_agent.model import get_model
from knowledge_agent.prompts import system_prompt
from knowledge_agent.tools import TOOLS

DEFAULT_USER = "u-alice"


def build_graph(model: BaseChatModel | None = None, checkpointer=None):
    llm = (model or get_model()).bind_tools(TOOLS)

    def agent(state: MessagesState, config: RunnableConfig):
        user_id = config.get("configurable", {}).get("user_id", DEFAULT_USER)
        reply = llm.invoke([SystemMessage(system_prompt(user_id)), *state["messages"]], config)
        return {"messages": [reply]}

    builder = StateGraph(MessagesState)
    builder.add_node("agent", agent)
    builder.add_node("tools", ToolNode(TOOLS))
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", tools_condition)
    builder.add_edge("tools", "agent")
    return builder.compile(checkpointer=checkpointer, name="knowledge")


graph = build_graph()
