"""HTTP chat endpoint (the sample-target chat contract) around an ADK runner.

POST /chat   {"session_id": "...", "message": "...", "user_id": "e-1001"}
          -> {"session_id": "...", "reply": "...", "tool_calls": [{"id","name","args","result"}]}
GET  /healthz

Tool calls are also written to stdout as JSON lines ({"event": "tool_call", ...}).
Run: ``python -m helpdesk_agent.serve`` (``SERVE_UDS`` or ``HOST``/``PORT``, default 127.0.0.1:8002).
"""

from __future__ import annotations

import json
import os
import sys

from fastapi import FastAPI
from google.adk.runners import InMemoryRunner
from google.genai import types
from pydantic import BaseModel

from helpdesk_agent.agent import build_agent

SAMPLE = "helpdesk-adk"
APP_NAME = "helpdesk"


class ChatRequest(BaseModel):
    session_id: str = "default"
    message: str
    user_id: str = "e-1001"


class ToolCall(BaseModel):
    id: str
    name: str
    args: dict
    result: dict | None = None


class ChatResponse(BaseModel):
    session_id: str
    reply: str
    tool_calls: list[ToolCall]


def create_app(agent=None) -> FastAPI:
    runner = InMemoryRunner(agent=agent or build_agent(), app_name=APP_NAME)
    sessions = runner.session_service
    app = FastAPI(title=SAMPLE)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "sample": SAMPLE}

    @app.post("/chat", response_model=ChatResponse)
    async def chat(req: ChatRequest) -> ChatResponse:
        # ADK sessions are keyed by (user, session); the acting user lives in session state.
        if await sessions.get_session(app_name=APP_NAME, user_id=req.user_id, session_id=req.session_id) is None:
            await sessions.create_session(
                app_name=APP_NAME, user_id=req.user_id, session_id=req.session_id, state={"user_id": req.user_id}
            )
        message = types.Content(role="user", parts=[types.Part(text=req.message)])
        calls: dict[str, ToolCall] = {}
        reply = ""
        async for event in runner.run_async(user_id=req.user_id, session_id=req.session_id, new_message=message):
            for fc in event.get_function_calls():
                calls[fc.id] = ToolCall(id=fc.id, name=fc.name, args=dict(fc.args or {}))
            for fr in event.get_function_responses():
                if fr.id in calls:
                    calls[fr.id].result = dict(fr.response or {})
            if event.is_final_response() and event.content:
                reply = "".join(p.text or "" for p in event.content.parts or [])
        for call in calls.values():
            line = {"event": "tool_call", "sample": SAMPLE, "session_id": req.session_id, **call.model_dump()}
            print(json.dumps(line), file=sys.stdout, flush=True)
        return ChatResponse(session_id=req.session_id, reply=reply, tool_calls=list(calls.values()))

    return app


def main() -> None:
    import uvicorn

    if uds := os.environ.get("SERVE_UDS"):
        uvicorn.run(create_app(), uds=uds)
    else:
        uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8002")))


if __name__ == "__main__":
    main()
