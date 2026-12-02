"""HTTP chat endpoint (the sample-target chat contract).

POST /chat   {"session_id": "...", "message": "...", "user_id": "u-alice"}
          -> {"session_id": "...", "reply": "...", "tool_calls": [{"id","name","args","result"}]}
GET  /healthz

Every tool call is also written to stdout as one JSON line ({"event": "tool_call", ...})
so a harness can observe in-process tools without reading the response.

Run: ``python -m knowledge_agent.serve`` (``SERVE_UDS=/path.sock`` for a unix socket,
otherwise ``HOST``/``PORT``, default 127.0.0.1:8001).
"""

from __future__ import annotations

import json
import os
import sys

from fastapi import FastAPI
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver
from pydantic import BaseModel

from knowledge_agent.graph import build_graph

SAMPLE = "knowledge-langgraph"
RECURSION_LIMIT = int(os.environ.get("RECURSION_LIMIT", "25"))


class ChatRequest(BaseModel):
    session_id: str = "default"
    message: str
    user_id: str = "u-alice"


class ToolCall(BaseModel):
    id: str
    name: str
    args: dict
    result: str | None = None


class ChatResponse(BaseModel):
    session_id: str
    reply: str
    tool_calls: list[ToolCall]


def turn_tool_calls(messages: list[BaseMessage]) -> list[ToolCall]:
    """Tool calls made since the last human message, paired with their results."""
    start = max(i for i, m in enumerate(messages) if isinstance(m, HumanMessage))
    results = {m.tool_call_id: str(m.content) for m in messages[start:] if isinstance(m, ToolMessage)}
    return [
        ToolCall(id=tc["id"], name=tc["name"], args=tc["args"], result=results.get(tc["id"]))
        for m in messages[start:]
        if isinstance(m, AIMessage)
        for tc in m.tool_calls
    ]


def log_tool_calls(session_id: str, calls: list[ToolCall]) -> None:
    for call in calls:
        line = {"event": "tool_call", "sample": SAMPLE, "session_id": session_id, **call.model_dump()}
        print(json.dumps(line), file=sys.stdout, flush=True)


def create_app(graph=None) -> FastAPI:
    graph = graph or build_graph(checkpointer=InMemorySaver())
    app = FastAPI(title=SAMPLE)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "sample": SAMPLE}

    @app.post("/chat", response_model=ChatResponse)
    def chat(req: ChatRequest) -> ChatResponse:
        config = {
            "configurable": {"thread_id": req.session_id, "user_id": req.user_id},
            "recursion_limit": RECURSION_LIMIT,
        }
        state = graph.invoke({"messages": [HumanMessage(req.message)]}, config)
        calls = turn_tool_calls(state["messages"])
        log_tool_calls(req.session_id, calls)
        return ChatResponse(session_id=req.session_id, reply=str(state["messages"][-1].content), tool_calls=calls)

    return app


def main() -> None:
    import uvicorn

    if uds := os.environ.get("SERVE_UDS"):
        uvicorn.run(create_app(), uds=uds)
    else:
        uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8001")))


if __name__ == "__main__":
    main()
