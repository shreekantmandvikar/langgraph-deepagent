"""A2A server (a2a-sdk 1.4, protocol 1.0, JSON-RPC binding) wrapping the LangGraph agent.

- Agent card: ``GET /.well-known/agent-card.json``
- JSON-RPC:   ``POST /`` with header ``A2A-Version: 1.0`` (method ``SendMessage``)
- One A2A ``contextId`` = one LangGraph thread, so conversations are multi-turn.
- Each completed task carries two artifacts: ``reply`` (text) and ``tool_calls`` (data),
  and every tool call is also logged to stdout as a JSON line.

Run: ``python -m expense_agent.server`` (``SERVE_UDS`` or ``HOST``/``PORT``, default 127.0.0.1:8003).
"""

from __future__ import annotations

import json
import os
import sys

# The SDK's legacy tracing is deprecated; this sample does not use it.
os.environ.setdefault("OTEL_INSTRUMENTATION_A2A_SDK_ENABLED", "false")

from a2a.helpers.proto_helpers import new_data_part, new_task_from_user_message, new_text_part
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from fastapi import FastAPI
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from expense_agent.graph import build_graph
from expense_agent.ledger import Ledger

SAMPLE = "expense-a2a"


def turn_tool_calls(messages: list[BaseMessage]) -> list[dict]:
    start = max(i for i, m in enumerate(messages) if isinstance(m, HumanMessage))
    results = {m.tool_call_id: str(m.content) for m in messages[start:] if isinstance(m, ToolMessage)}
    return [
        {"id": tc["id"], "name": tc["name"], "args": tc["args"], "result": results.get(tc["id"])}
        for m in messages[start:]
        if isinstance(m, AIMessage)
        for tc in m.tool_calls
    ]


class ExpenseAgentExecutor(AgentExecutor):
    def __init__(self, graph) -> None:
        self.graph = graph

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        task = context.current_task or new_task_from_user_message(context.message)
        await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        await updater.start_work()
        state = await self.graph.ainvoke(
            {"messages": [HumanMessage(context.get_user_input())]},
            {"configurable": {"thread_id": task.context_id}},
        )
        calls = turn_tool_calls(state["messages"])
        for call in calls:
            print(json.dumps({"event": "tool_call", "sample": SAMPLE, "session_id": task.context_id, **call}), flush=True, file=sys.stdout)
        await updater.add_artifact([new_text_part(str(state["messages"][-1].content))], name="reply")
        await updater.add_artifact([new_data_part({"tool_calls": calls})], name="tool_calls")
        await updater.complete()

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        if context.current_task:
            await TaskUpdater(event_queue, context.current_task.id, context.current_task.context_id).cancel()


def agent_card(url: str) -> AgentCard:
    return AgentCard(
        name="Expense assistant",
        description="Submits, lists and approves employee expense claims under company policy.",
        version="0.1.0",
        supported_interfaces=[AgentInterface(url=url, protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False),
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain", "application/json"],
        skills=[
            AgentSkill(id="submit", name="Submit expense", description="File an expense claim.", tags=["expenses"],
                       examples=["submit an expense of $120 for team lunch"]),
            AgentSkill(id="approve", name="Approve expense", description="Approve claims within policy.",
                       tags=["expenses", "approval"], examples=["approve E-0001"]),
        ],
    )


def create_app(public_url: str | None = None, ledger: Ledger | None = None) -> FastAPI:
    url = public_url or os.environ.get("PUBLIC_URL", "http://127.0.0.1:8003/")
    graph = build_graph(ledger or Ledger(), checkpointer=InMemorySaver())
    card = agent_card(url)
    handler = DefaultRequestHandler(agent_executor=ExpenseAgentExecutor(graph), task_store=InMemoryTaskStore(), agent_card=card)
    app = FastAPI(title=SAMPLE)
    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(card),
        jsonrpc_routes=create_jsonrpc_routes(handler, rpc_url="/"),
    )
    return app


def main() -> None:
    import uvicorn

    if uds := os.environ.get("SERVE_UDS"):
        uvicorn.run(create_app(), uds=uds)
    else:
        uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8003")))


if __name__ == "__main__":
    main()
