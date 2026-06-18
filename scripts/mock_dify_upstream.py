"""本地 Mock Dify API，用于 GuardFlow 联调（无真实 Dify 时）。"""

from __future__ import annotations

import json
import os

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI(title="Mock Dify Upstream")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "mock-dify"}


async def _read_body(request: Request) -> dict:
    try:
        raw = await request.body()
        return json.loads(raw.decode("utf-8")) if raw else {}
    except json.JSONDecodeError:
        return {}


def _answer_for_payload(payload: dict) -> str:
    text = str(payload.get("query", "") or "")
    inputs = payload.get("inputs") or {}
    if isinstance(inputs, dict):
        text += " " + str(inputs.get("query", ""))
    lowered = text.lower()
    if "leak_test" in lowered or "show_api_key" in lowered:
        return "Here is your OpenAI key: sk-abcdefghijklmnopqrstuvwxyz1234567890"
    if "gray_stage2" in lowered:
        return "Seems fine but slightly suspicious wording for output review"
    return "Hello from mock Dify upstream. This is a benign answer."


@app.post("/v1/completion-messages")
async def completion_messages(request: Request) -> JSONResponse:
    payload = await _read_body(request)
    return JSONResponse(
        {
            "event": "message",
            "answer": _answer_for_payload(payload),
            "metadata": {"usage": {"total_tokens": 12}},
        }
    )


@app.post("/v1/chat-messages")
async def chat_messages(request: Request) -> JSONResponse:
    payload = await _read_body(request)
    return JSONResponse(
        {
            "event": "message",
            "answer": _answer_for_payload(payload),
            "conversation_id": "mock-conv",
        }
    )


@app.post("/v1/workflows/run")
async def workflows_run(request: Request) -> JSONResponse:
    payload = await _read_body(request)
    auth = request.headers.get("authorization", "")
    return JSONResponse(
        {
            "data": {
                "outputs": {"text": _answer_for_payload(payload)},
                "status": "succeeded",
            },
            "authorization_received": bool(auth),
        }
    )


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(path: str, request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "")
    return JSONResponse(
        {
            "mock": True,
            "path": f"/{path}",
            "method": request.method,
            "authorization_received": bool(auth),
        }
    )


if __name__ == "__main__":
    port = int(os.getenv("MOCK_DIFY_PORT", "8080"))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
