from __future__ import annotations

import json
import os
from collections import deque
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from engine import security_check as engine_security_check
from engine.async_audit import append_audit_log, get_audit_logger, reset_audit_logger
from engine.config_loader import get_runtime_config, hot_reload_config, start_config_watcher, stop_config_watcher
from engine.defense_pipeline import execute_defense_pipeline, serialize_prompt
from engine.flow_resume import allow_pending_flow, deny_pending_flow
from engine.gateway_routes import (
    ALL_DEFENDED_ROUTES,
    DIFY_CORE_ROUTES,
    dify_tool_name,
    is_dify_core_path,
    normalize_path,
)
from engine.gray_traffic import predict_gray_traffic
from engine.metrics import get_stats_snapshot, maybe_seed_demo_environment
from engine.output_pipeline import guard_upstream_response
from engine.rate_limit import GatewayRateLimitMiddleware
from engine.review_queue import (
    REVIEW_QUEUE_CLIENTS,
    clear_review_queue,
    get_review_items,
    handle_review_ws_message,
    set_external_review_broadcast,
)
from engine.traffic_predictor import build_traffic_predictor, get_feedback_stats, reset_traffic_predictor

DASHBOARD_URL = os.getenv("GUARDFLOW_DASHBOARD_URL", "http://127.0.0.1:8001").rstrip("/")
PROXY_URL = os.getenv("GUARDFLOW_PROXY_URL", "http://127.0.0.1:8000").rstrip("/")
AUDIT_LOG_PATH = os.getenv("GUARDFLOW_AUDIT_LOG", "audit.log")
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
UPSTREAM_TIMEOUT = float(os.getenv("GUARDFLOW_UPSTREAM_TIMEOUT", "60"))

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_RESPONSE_STRIP_HEADERS = frozenset({"content-encoding", "transfer-encoding", "connection", "keep-alive"})

# pytest 通过 monkeypatch 替换此模块级绑定以绕过 Stage 1。
security_check = engine_security_check


async def _push_review_event_to_dashboard(review_item: dict[str, Any]) -> None:
    """跨进程桥接：将 Stage 3 审批卡实时推送到 Dashboard :8001 WebSocket 大屏。"""
    if not DASHBOARD_URL:
        return
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            await client.post(f"{DASHBOARD_URL}/internal/review_queue/push", json=review_item)
    except Exception:
        pass


@asynccontextmanager
async def proxy_lifespan(app: FastAPI):
    reset_audit_logger()
    reset_traffic_predictor()
    get_audit_logger(AUDIT_LOG_PATH)
    clear_review_queue()
    set_external_review_broadcast(_push_review_event_to_dashboard)

    logger = get_audit_logger()
    await logger.start()
    hot_reload_config(source="startup", write_audit=False)
    if maybe_seed_demo_environment(AUDIT_LOG_PATH):
        await logger.flush()
    await start_config_watcher()

    app.state.upstream_client = httpx.AsyncClient(timeout=UPSTREAM_TIMEOUT)
    try:
        yield
    finally:
        await app.state.upstream_client.aclose()
        set_external_review_broadcast(None)
        await stop_config_watcher()
        await logger.stop()


app = FastAPI(title="GuardFlow Proxy", lifespan=proxy_lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GatewayRateLimitMiddleware)

if FRONTEND_DIR.is_dir():
    app.mount("/frontend", StaticFiles(directory=str(FRONTEND_DIR)), name="frontend")


def _request_source(request: Request) -> str:
    client_host = request.client.host if request.client else "unknown"
    return f"{client_host}:{request.url.path}"


def _normalize_audit_record(record: dict[str, Any]) -> dict[str, Any]:
    reason = str(record.get("reason", ""))
    action = str(record.get("action") or ("block" if reason.lower().startswith("blocked") else "allow"))
    return {
        "timestamp": record.get("timestamp", ""),
        "source": record.get("source", "unknown"),
        "action": action,
        "reason": reason,
    }


def _load_recent_audit_records(limit: int) -> list[dict[str, Any]]:
    log_path = Path(AUDIT_LOG_PATH)
    if not log_path.exists():
        return []

    recent_lines: deque[str] = deque(maxlen=limit)
    with log_path.open("r", encoding="utf-8") as audit_file:
        for line in audit_file:
            if line.strip():
                recent_lines.append(line)

    records: list[dict[str, Any]] = []
    for line in recent_lines:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            records.append(_normalize_audit_record(parsed))

    return records


def _parse_request_body(raw_body: bytes) -> Any:
    if not raw_body:
        return None
    try:
        return json.loads(raw_body)
    except json.JSONDecodeError:
        return raw_body.decode("utf-8", errors="ignore")


def _enrich_request_context(parsed_body: Any, path: str) -> Any:
    """为审批队列 / WebSocket 广播补充路由上下文，不改变转发原始 body。"""
    if isinstance(parsed_body, dict):
        enriched = dict(parsed_body)
        enriched.setdefault("_route", path)
        return enriched
    return parsed_body


def _coerce_security_payload(parsed_body: Any, path: str) -> Any:
    """将 Dify 原生 JSON 归一化为 security_check 可研判的 tool_call 结构。"""
    if not isinstance(parsed_body, dict):
        return parsed_body
    if "tool_name" in parsed_body and "parameters" in parsed_body:
        return parsed_body

    if not is_dify_core_path(path):
        return parsed_body

    parameters: dict[str, Any] = {}
    if "query" in parsed_body:
        parameters["query"] = parsed_body["query"]
    if "inputs" in parsed_body:
        parameters["inputs"] = parsed_body["inputs"]
    if "user" in parsed_body:
        parameters["user"] = parsed_body["user"]

    passthrough_keys = {
        "response_mode",
        "conversation_id",
        "files",
        "auto_generate_name",
        "parent_message_id",
    }
    for key, value in parsed_body.items():
        if key in {"query", "inputs", "user", *passthrough_keys}:
            continue
        parameters[key] = value

    return {
        "tool_name": dify_tool_name(path),
        "parameters": parameters,
        "_route": path,
        "_dify_native": True,
    }


def _build_defense_prompt(parsed_body: Any, path: str) -> str:
    """从 query / inputs 提取 Stage 2 灰色流量研判文本。"""
    if not isinstance(parsed_body, dict):
        return serialize_prompt(parsed_body)

    fragments: list[str] = [f"route:{path}"]
    query = parsed_body.get("query")
    if isinstance(query, str) and query.strip():
        fragments.append(f"query:{query}")

    inputs = parsed_body.get("inputs")
    if inputs is not None:
        fragments.append(f"inputs:{json.dumps(inputs, ensure_ascii=False)}")

    if "tool_name" in parsed_body and "parameters" in parsed_body:
        fragments.append(serialize_prompt(parsed_body))

    return "\n".join(fragments) if len(fragments) > 1 else serialize_prompt(parsed_body)


def _resolve_upstream_base() -> str:
    """每次转发时动态解析上游地址，支持不重启变更 GUARDFLOW_UPSTREAM_URL。"""
    return (os.getenv("GUARDFLOW_UPSTREAM_URL") or os.getenv("DIFY_BACKEND_URL") or "http://127.0.0.1:3000").rstrip("/")


def _normalize_forward_path(path: str) -> str:
    return normalize_path(path)


def _build_upstream_url(request: Request) -> str:
    """拼接上游完整 URL：动态 base + 原始 path（/v1/chat-messages 等）+ query。"""
    base = _resolve_upstream_base()
    path = _normalize_forward_path(request.url.path)
    target = f"{base}{path}"
    if request.url.query:
        target = f"{target}?{request.url.query}"
    return target


def _make_security_check(path: str) -> Callable[..., dict[str, Any]]:
    def _check(payload: Any, source: str = "unknown") -> dict[str, Any]:
        coerced = _coerce_security_payload(payload, path)
        return security_check(coerced, source=source)

    return _check


def _filter_forward_headers(request: Request) -> dict[str, str]:
    """剔除 hop-by-hop 传输层头部，100% 保留 Authorization: Bearer 等业务鉴权头。"""
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        lowered = key.lower()
        if lowered in _HOP_BY_HOP_HEADERS:
            continue
        headers[key] = value
    auth = request.headers.get("authorization")
    if auth and "authorization" not in {k.lower() for k in headers}:
        headers["Authorization"] = auth
    return headers


def _filter_response_headers(headers: httpx.Headers) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key.lower() not in _RESPONSE_STRIP_HEADERS}


def _audit_upstream_failure(
    request: Request,
    *,
    upstream_target: str,
    error_code: str,
    status_code: int,
    message: str = "",
) -> None:
    """上游不可达 / 超时时写入 upstream_unreachable 审计条目。"""
    append_audit_log(
        _request_source(request),
        "upstream_error",
        "upstream_unreachable",
        extra={
            "error": error_code,
            "upstream": upstream_target,
            "upstream_base": _resolve_upstream_base(),
            "path": request.url.path,
            "method": request.method,
            "status_code": status_code,
            "message": message,
            "client_host": request.client.host if request.client else "unknown",
        },
    )


def _upstream_gateway_error(
    request: Request,
    *,
    upstream_target: str,
    status_code: int,
    error_code: str,
    message: str = "",
) -> JSONResponse:
    _audit_upstream_failure(
        request,
        upstream_target=upstream_target,
        error_code=error_code,
        status_code=status_code,
        message=message,
    )
    payload: dict[str, Any] = {
        "error": error_code,
        "upstream": _resolve_upstream_base(),
        "upstream_target": upstream_target,
        "path": request.url.path,
    }
    if message:
        payload["message"] = message
    return JSONResponse(status_code=status_code, content=payload)


async def _forward_to_dify(request: Request, raw_body: bytes) -> Response:
    """透明代理：原路径 + 原 Headers（含 Bearer）+ 原 body；上游错误 RFC 502/504 + 审计。"""
    upstream_target = _build_upstream_url(request)
    headers = _filter_forward_headers(request)
    client: httpx.AsyncClient = request.app.state.upstream_client

    try:
        upstream_response = await client.request(
            method=request.method,
            url=upstream_target,
            content=raw_body,
            headers=headers,
        )
    except httpx.ConnectError as exc:
        return _upstream_gateway_error(
            request,
            upstream_target=upstream_target,
            status_code=502,
            error_code="upstream_unreachable",
            message=str(exc),
        )
    except httpx.TimeoutException as exc:
        return _upstream_gateway_error(
            request,
            upstream_target=upstream_target,
            status_code=504,
            error_code="upstream_timeout",
            message=str(exc),
        )
    except httpx.HTTPError as exc:
        return _upstream_gateway_error(
            request,
            upstream_target=upstream_target,
            status_code=502,
            error_code="upstream_error",
            message=str(exc),
        )

    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=_filter_response_headers(upstream_response.headers),
        media_type=upstream_response.headers.get("content-type"),
    )


async def _forward_to_dify_with_output_guard(request: Request, raw_body: bytes) -> Response:
    upstream_response = await _forward_to_dify(request, raw_body)
    return await guard_upstream_response(
        request,
        upstream_response,
        source=_request_source(request),
        route=request.url.path,
        predict_gray_traffic=predict_gray_traffic,
    )


async def proxy_to_dify(request: Request) -> Response:
    """纵深防御链统一入口：Stage1 静态 → Stage2 模型 → Stage3 WebSocket 审批挂起。"""
    raw_body = await request.body()
    parsed_body = _parse_request_body(raw_body)
    path = request.url.path
    context_body = _enrich_request_context(parsed_body, path)
    source = _request_source(request)
    prompt = _build_defense_prompt(parsed_body, path)

    return await execute_defense_pipeline(
        request,
        raw_body,
        context_body,
        source,
        prompt,
        security_check=_make_security_check(path),
        predict_gray_traffic=predict_gray_traffic,
        forward_to_upstream=_forward_to_dify_with_output_guard,
    )


async def _review_websocket_handler(websocket: WebSocket) -> None:
    """WebSocket 审批通道：Proxy :8000 直连与 Dashboard :8001 桥接共用。"""
    await websocket.accept()
    REVIEW_QUEUE_CLIENTS.add(websocket)
    try:
        await websocket.send_json({"type": "review_queue", "items": get_review_items()})
        while True:
            message = await websocket.receive_json()
            http_request = Request(websocket.scope, websocket.receive)
            response = await handle_review_ws_message(message, request=http_request)
            await websocket.send_json(response)
    except WebSocketDisconnect:
        pass
    finally:
        REVIEW_QUEUE_CLIENTS.discard(websocket)


@app.get("/internal/audit/recent")
def recent_audit(limit: int = Query(default=20, ge=1, le=200)) -> dict[str, Any]:
    records = _load_recent_audit_records(limit)
    return {
        "items": records,
        "count": len(records),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/internal/review_queue")
def get_review_queue() -> dict[str, Any]:
    items = get_review_items()
    return {"items": items, "count": len(items), "generated_at": datetime.now(timezone.utc).isoformat()}


class ReviewResolveRequest(BaseModel):
    action: str = Field(..., pattern="^(approve|reject)$")
    admin: str = Field(default="admin")


class FlowApproveRequest(BaseModel):
    flow_id: str = Field(..., min_length=1)
    action: str = Field(..., pattern="^(allow|deny)$")
    admin: str = Field(default="admin")


@app.post("/api/v1/approve")
async def approve_flow(body: FlowApproveRequest, request: Request) -> Response:
    """Stateless Stage 3 callback: deny or resume-and-forward a pending flow."""
    if body.action == "deny":
        denied = await deny_pending_flow(body.flow_id, admin=body.admin)
        if denied is None:
            return JSONResponse(
                status_code=404,
                content={"type": "error", "message": "flow not found", "flow_id": body.flow_id},
            )
        return JSONResponse(content=denied)

    upstream_response, meta = await allow_pending_flow(
        body.flow_id,
        request,
        admin=body.admin,
        predict_gray_traffic=predict_gray_traffic,
    )
    if upstream_response is None:
        status_code = 404 if meta.get("message") == "flow not found" else 409
        return JSONResponse(status_code=status_code, content=meta)
    return upstream_response


@app.post("/internal/review_queue/{review_id}/resolve")
async def resolve_review_http(review_id: str, body: ReviewResolveRequest, request: Request) -> dict[str, Any]:
    """Legacy HTTP resolve adapter; delegates to stateless flow resume."""
    if body.action == "reject":
        denied = await deny_pending_flow(review_id, admin=body.admin)
        if denied is None:
            return {"type": "error", "message": "review item not found", "review_id": review_id}
        return {
            "type": "review_resolved",
            "flow_id": review_id,
            "review_id": review_id,
            "status": "rejected",
            "item": denied.get("item"),
        }

    _response, meta = await allow_pending_flow(
        review_id,
        request,
        admin=body.admin,
        predict_gray_traffic=predict_gray_traffic,
    )
    if _response is None:
        return meta
    item = meta.get("item") or {}
    return {
        "type": "review_resolved",
        "flow_id": review_id,
        "review_id": review_id,
        "status": item.get("status", "approved"),
        "item": item,
    }


@app.get("/api/runtime")
def api_runtime() -> dict[str, Any]:
    """前端大屏运行时配置：单开 Proxy :8000 时与 Dashboard 双端部署均可用。"""
    runtime = get_runtime_config()
    predictor = build_traffic_predictor()
    primary = predictor.primary if hasattr(predictor, "primary") else predictor
    return {
        "dashboardUrl": DASHBOARD_URL,
        "proxyUrl": PROXY_URL,
        "upstreamUrl": _resolve_upstream_base(),
        "predictor": {
            "mode": runtime.predictor_mode,
            "primary": type(primary).__name__,
            "shadow": runtime.predictor_shadow,
            "classifierModel": runtime.classifier_model or None,
        },
        "defenseMode": runtime.defense_mode,
        "outputGuardEnabled": runtime.output_guard_enabled,
        "feedback": get_feedback_stats(),
        "paths": {
            "stats": "/api/stats",
            "audit": "/internal/audit/recent",
            "configReload": "/api/config/reload",
            "reviewWs": "/ws/review",
            "reviewResolve": "/internal/review_queue",
            "flowApprove": "/api/v1/approve",
        },
    }


@app.get("/api/feedback/stats")
def api_feedback_stats() -> dict[str, Any]:
    return get_feedback_stats()


@app.get("/api/stats")
async def api_stats() -> dict[str, Any]:
    logger = get_audit_logger()
    return get_stats_snapshot(logger.io_status(), audit_path=AUDIT_LOG_PATH)


@app.post("/internal/config/reload")
def reload_config() -> dict[str, Any]:
    return hot_reload_config(source="proxy_api")


@app.post("/api/config/reload")
def api_config_reload() -> dict[str, Any]:
    return hot_reload_config(source="api_config_reload")


@app.websocket("/internal/review_queue/ws")
async def review_queue_ws(websocket: WebSocket) -> None:
    await _review_websocket_handler(websocket)


@app.websocket("/ws/review")
async def review_ws(websocket: WebSocket) -> None:
    await _review_websocket_handler(websocket)


for _dify_path in sorted(DIFY_CORE_ROUTES):
    app.add_api_route(
        _dify_path,
        proxy_to_dify,
        methods=["POST"],
        name=f"guard_{_dify_path.strip('/').replace('/', '_')}",
    )


@app.api_route("/v1/tools/execute", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def proxy_tools_execute(request: Request) -> Response:
    if request.method == "OPTIONS":
        return Response(status_code=204)
    return await proxy_to_dify(request)


@app.get("/health")
def health() -> dict[str, Any]:
    runtime = get_runtime_config()
    return {
        "status": "ok",
        "upstream": _resolve_upstream_base(),
        "dashboard": DASHBOARD_URL,
        "proxy": PROXY_URL,
        "defense_mode": runtime.defense_mode,
        "output_guard_enabled": runtime.output_guard_enabled,
        "predictor_mode": runtime.predictor_mode,
        "defended_routes": sorted(ALL_DEFENDED_ROUTES),
    }


@app.get("/", response_model=None)
def index() -> FileResponse | JSONResponse:
    """Serve the iOS HIG observability dashboard; path is cwd-independent."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.is_file():
        return JSONResponse(
            status_code=404,
            content={
                "error": "frontend_not_found",
                "expected": str(index_path),
                "hint": "Ensure frontend/ is copied into the image or repo root.",
            },
        )
    return FileResponse(index_path)
