from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from engine.async_audit import get_audit_logger, reset_audit_logger
from engine.config_loader import hot_reload_config, start_config_watcher, stop_config_watcher
from engine.metrics import get_stats_snapshot, maybe_seed_demo_environment
from engine.review_queue import (
    REVIEW_QUEUE_CLIENTS,
    broadcast_review_queue,
    get_review_items,
    handle_review_ws_message,
    relay_review_card,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
AUDIT_LOG_PATH = PROJECT_ROOT / "audit.log"
PROXY_URL = os.getenv("GUARDFLOW_PROXY_URL", "http://127.0.0.1:8000").rstrip("/")
DASHBOARD_AUDIT_LOG = Path(os.getenv("GUARDFLOW_AUDIT_LOG", AUDIT_LOG_PATH))

CORS_ORIGINS = [
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8001",
    "http://localhost:8000",
    "http://localhost:8001",
]


def load_audit_logs() -> list[dict[str, Any]]:
    log_path = Path(os.getenv("GUARDFLOW_AUDIT_LOG", AUDIT_LOG_PATH))
    if not log_path.exists():
        return []

    records: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            reason = str(record.get("reason", ""))
            action = str(record.get("action", "block" if "blocked" in reason.lower() else "allow")).lower()
            records.append(
                {
                    "timestamp": str(record.get("timestamp", "")),
                    "source": str(record.get("source", "")),
                    "reason": reason,
                    "action": action,
                }
            )
    return records


async def _proxy_get(path: str, *, params: dict[str, Any] | None = None) -> JSONResponse:
    query = f"?{urlencode(params)}" if params else ""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{PROXY_URL}{path}{query}")
            return JSONResponse(status_code=response.status_code, content=response.json())
    except Exception as exc:
        return JSONResponse(
            status_code=502,
            content={"error": "proxy_unreachable", "message": str(exc), "proxy": PROXY_URL},
        )


async def _proxy_post(path: str, body: dict[str, Any]) -> JSONResponse:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(f"{PROXY_URL}{path}", json=body)
            return JSONResponse(status_code=response.status_code, content=response.json())
    except Exception as exc:
        return JSONResponse(
            status_code=502,
            content={"error": "proxy_unreachable", "message": str(exc), "proxy": PROXY_URL},
        )


def load_review_queue() -> list[dict[str, Any]]:
    try:
        response = httpx.get(f"{PROXY_URL}/internal/review_queue", timeout=2.0)
        response.raise_for_status()
    except Exception:
        return get_review_items()

    payload = response.json()
    items = payload.get("items", []) if isinstance(payload, dict) else []
    return items if isinstance(items, list) else []


def load_policy_snapshot() -> dict[str, tuple[str, ...]]:
    from engine.config_loader import get_security_config

    return get_security_config(refresh=True)


@asynccontextmanager
async def dashboard_lifespan(_: FastAPI):
    reset_audit_logger()
    get_audit_logger(DASHBOARD_AUDIT_LOG)
    logger = get_audit_logger()
    await logger.start()
    hot_reload_config(source="startup", write_audit=False)
    if maybe_seed_demo_environment(DASHBOARD_AUDIT_LOG):
        await logger.flush()
    await start_config_watcher()
    try:
        yield
    finally:
        await stop_config_watcher()
        await logger.stop()


app = FastAPI(title="GuardFlow Dashboard", lifespan=dashboard_lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _index_html_path() -> Path:
    """返回前端首页绝对路径，避免进程工作目录变化导致 FileResponse 404。"""
    return FRONTEND_DIR / "index.html"


@app.get("/")
async def read_index() -> Response:
    index_path = _index_html_path()
    if not index_path.is_file():
        return JSONResponse(status_code=404, content={"detail": "frontend/index.html not found"})
    return FileResponse(index_path, media_type="text/html")


@app.get("/api/runtime")
async def api_runtime() -> dict[str, Any]:
    """前端大屏运行时配置：Dashboard 与 Proxy 双端桥接。"""
    predictor: dict[str, Any] | None = None
    feedback: dict[str, Any] | None = None
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{PROXY_URL}/api/runtime")
            if response.status_code == 200:
                payload = response.json()
                predictor = payload.get("predictor")
                feedback = payload.get("feedback")
    except Exception:
        pass

    return {
        "dashboardUrl": os.getenv("GUARDFLOW_DASHBOARD_URL", "http://127.0.0.1:8001"),
        "proxyUrl": PROXY_URL,
        "predictor": predictor,
        "feedback": feedback,
        "paths": {
            "stats": "/api/stats",
            "audit": "/internal/audit/recent",
            "configReload": "/api/config/reload",
            "reviewWs": "/ws/review",
            "reviewResolve": "/internal/review_queue",
        },
    }


@app.get("/api/stats")
async def api_stats() -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{PROXY_URL}/api/stats")
            if response.status_code == 200:
                return response.json()
    except Exception:
        pass

    logger = get_audit_logger()
    return get_stats_snapshot(logger.io_status(), audit_path=DASHBOARD_AUDIT_LOG)


@app.get("/internal/audit/recent")
async def audit_recent_proxy(limit: int = Query(default=30, ge=1, le=200)) -> JSONResponse:
    proxied = await _proxy_get("/internal/audit/recent", params={"limit": limit})
    if proxied.status_code == 200:
        return proxied

    records = load_audit_logs()[-limit:]
    return JSONResponse(
        content={
            "items": records,
            "count": len(records),
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": "dashboard_fallback",
        }
    )


@app.post("/internal/review_queue/{review_id}/resolve")
async def resolve_review_proxy(review_id: str, body: dict[str, Any]) -> JSONResponse:
    return await _proxy_post(f"/internal/review_queue/{review_id}/resolve", body)


@app.post("/internal/review_queue/push")
async def review_queue_push(body: dict[str, Any]) -> dict[str, str]:
    """接收 Proxy :8000 跨进程推送的 Stage 3 审批事件，广播给本进程 WS 客户端。"""
    await relay_review_card(body)
    return {"status": "ok"}


@app.post("/api/config/reload")
async def api_config_reload() -> dict[str, Any]:
    result = await asyncio.to_thread(hot_reload_config, "dashboard_api")
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            proxy_response = await client.post(f"{PROXY_URL}/api/config/reload")
            proxy_response.raise_for_status()
            result["proxy"] = proxy_response.json()
    except Exception as exc:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                fallback = await client.post(f"{PROXY_URL}/internal/config/reload")
                if fallback.status_code == 200:
                    result["proxy"] = fallback.json()
                else:
                    result["proxy"] = {"status": "unreachable", "error": str(exc)}
        except Exception:
            result["proxy"] = {"status": "unreachable", "error": str(exc)}
    return result


@app.websocket("/ws/review")
async def review_ws(websocket: WebSocket) -> None:
    await websocket.accept()
    REVIEW_QUEUE_CLIENTS.add(websocket)
    try:
        queue_items = load_review_queue() or get_review_items()
        await websocket.send_json({"type": "review_queue", "items": queue_items})
        while True:
            message = await websocket.receive_json()
            message_type = str(message.get("type", ""))
            review_id = str(message.get("review_id", ""))

            if message_type in {"approve", "reject"} and review_id:
                try:
                    async with httpx.AsyncClient(timeout=5.0) as client:
                        proxy_response = await client.post(
                            f"{PROXY_URL}/internal/review_queue/{review_id}/resolve",
                            json={
                                "action": message_type,
                                "admin": str(message.get("admin", "dashboard")),
                            },
                        )
                        response = proxy_response.json()
                except Exception:
                    response = await handle_review_ws_message(message)
            else:
                response = await handle_review_ws_message(message)

            await websocket.send_json(response)
            if response.get("type") == "review_resolved":
                await broadcast_review_queue()
                refreshed = load_review_queue() or get_review_items()
                await websocket.send_json({"type": "review_queue", "items": refreshed})
    except WebSocketDisconnect:
        pass
    finally:
        REVIEW_QUEUE_CLIENTS.discard(websocket)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "dashboard", "proxy": PROXY_URL}


if FRONTEND_DIR.is_dir():
    app.mount("/frontend", StaticFiles(directory=str(FRONTEND_DIR)), name="frontend")


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def render_dashboard() -> None:
    logs = load_audit_logs()
    review_items = load_review_queue()
    policy_snapshot = load_policy_snapshot()
    latest_logs = logs[-20:]
    blocked_logs = [item for item in logs if item["action"] in {"block", "suspicious"}]

    print("GuardFlow Audit Monitor")
    print("=" * 80)
    print(f"Total logs: {len(logs)}")
    print(f"Blocked attacks: {len(blocked_logs)}")
    print(f"Pending reviews: {len(review_items)}")
    print(f"Showing: {len(latest_logs)} latest records")
    print()

    print("Policy hot reload")
    print("-" * 80)
    print("sensitive_keywords:", ", ".join(policy_snapshot.get("sensitive_keywords", ())))
    print("prompt_injection_keywords:", ", ".join(policy_snapshot.get("prompt_injection_keywords", ())))
    print("suspicious_tool_name_parts:", ", ".join(policy_snapshot.get("suspicious_tool_name_parts", ())))
    print()

    if blocked_logs:
        print("ALERT: blocked or suspicious traffic detected")
        print(f"Latest reason: {blocked_logs[-1].get('reason', '')}")
        print()

    print("Latest 20 logs")
    print("-" * 80)
    for item in latest_logs:
        print(
            f"[{item.get('timestamp', '')}] "
            f"{item.get('action', '').upper():<6} "
            f"{item.get('source', '')} "
            f"{item.get('reason', '')}"
        )

    if not latest_logs:
        print("No audit records found.")

    print()
    print("Pending review queue")
    print("-" * 80)
    for item in review_items[:10]:
        print(
            f"[{item.get('created_at', '')}] "
            f"{item.get('tool_name', '')} "
            f"{item.get('status', '')} "
            f"{item.get('reason', '')}"
        )

    if not review_items:
        print("No pending reviews.")


def main() -> None:
    parser = argparse.ArgumentParser(description="GuardFlow audit log monitor")
    parser.add_argument("--watch", action="store_true", help="Refresh every second")
    parser.add_argument("--serve", action="store_true", help="Run FastAPI dashboard server")
    parser.add_argument("--host", default=os.getenv("GUARDFLOW_BIND_HOST", "127.0.0.1"), help="Bind host")
    parser.add_argument("--port", type=int, default=8001, help="Dashboard server port")
    args = parser.parse_args()

    if args.serve:
        import uvicorn

        uvicorn.run("dashboard.app:app", host=args.host, port=args.port, reload=False)
        return

    if not args.watch:
        render_dashboard()
        return

    try:
        while True:
            clear_screen()
            render_dashboard()
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
