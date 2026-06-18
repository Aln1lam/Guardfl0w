from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any

from starlette.requests import Request

from engine.async_audit import append_audit_log
from engine.flow_store import (
    FLOW_STATUS_PENDING,
    FLOW_STATUS_REJECTED,
    build_flow_record,
    load_flow,
    new_flow_id,
    notify_review_webhook,
    save_flow,
    update_flow,
)

# In-process index for dashboard WebSocket snapshots (metadata only; source of truth is KV).
REVIEW_QUEUE: dict[str, dict[str, Any]] = {}
REVIEW_QUEUE_CLIENTS: set[Any] = set()

ExternalReviewBroadcastFn = Callable[[dict[str, Any]], Awaitable[None]]
_EXTERNAL_REVIEW_BROADCAST: ExternalReviewBroadcastFn | None = None


def set_external_review_broadcast(handler: ExternalReviewBroadcastFn | None) -> None:
    global _EXTERNAL_REVIEW_BROADCAST
    _EXTERNAL_REVIEW_BROADCAST = handler


def _extract_user(payload: Any) -> str:
    if not isinstance(payload, dict):
        return ""
    if payload.get("user"):
        return str(payload["user"])
    parameters = payload.get("parameters")
    if isinstance(parameters, dict) and parameters.get("user"):
        return str(parameters["user"])
    return ""


def _extract_route(payload: Any) -> str:
    if isinstance(payload, dict):
        route = payload.get("_route")
        if route:
            return str(route)
        source = str(payload.get("source", ""))
        if ":" in source:
            return source.split(":", 1)[1]
    return ""


def _extract_prompt(payload: Any) -> str:
    if not isinstance(payload, dict):
        return str(payload)[:2000] if payload is not None else ""

    fragments: list[str] = []
    route = _extract_route(payload)
    if route:
        fragments.append(f"route:{route}")

    query = payload.get("query")
    if isinstance(query, str) and query.strip():
        fragments.append(f"query:{query}")

    inputs = payload.get("inputs")
    if inputs is not None:
        fragments.append(f"inputs:{json.dumps(inputs, ensure_ascii=False)}")

    parameters = payload.get("parameters")
    if isinstance(parameters, dict):
        if parameters.get("query"):
            fragments.append(f"query:{parameters['query']}")
        if parameters.get("inputs") is not None:
            fragments.append(f"inputs:{json.dumps(parameters['inputs'], ensure_ascii=False)}")
        for key, value in parameters.items():
            if key in {"query", "inputs", "user"}:
                continue
            fragments.append(f"{key}:{value}")

    if fragments:
        return "\n".join(fragments)[:2000]
    return str(payload)[:2000]


def _review_item_from_flow(flow: dict[str, Any]) -> dict[str, Any]:
    """Dashboard/WebSocket-facing projection of a persisted flow."""
    flow_id = str(flow.get("flow_id") or flow.get("id", ""))
    return {
        "id": flow_id,
        "flow_id": flow_id,
        "status": flow.get("status", FLOW_STATUS_PENDING),
        "direction": flow.get("direction", "input"),
        "source": flow.get("source", ""),
        "reason": flow.get("reason", ""),
        "tool_name": flow.get("tool_name", ""),
        "parameters": flow.get("parsed_body", {}).get("parameters", {})
        if isinstance(flow.get("parsed_body"), dict)
        else {},
        "prompt": flow.get("prompt", ""),
        "user": flow.get("user", ""),
        "route": flow.get("route", ""),
        "attack_type": flow.get("attack_type", ""),
        "ai_prediction": flow.get("ai_prediction", {}),
        "created_at": flow.get("created_at", ""),
    }


def get_review_items() -> list[dict[str, Any]]:
    return sorted(REVIEW_QUEUE.values(), key=lambda item: item["created_at"])


async def broadcast_review_queue() -> None:
    payload = {"type": "review_queue", "items": get_review_items()}
    dead_clients: list[Any] = []
    for client in list(REVIEW_QUEUE_CLIENTS):
        try:
            await client.send_json(payload)
        except Exception:
            dead_clients.append(client)

    for client in dead_clients:
        REVIEW_QUEUE_CLIENTS.discard(client)


async def _register_review_item(review_item: dict[str, Any]) -> None:
    flow_id = str(review_item.get("flow_id") or review_item.get("id", ""))
    REVIEW_QUEUE[flow_id] = review_item
    await broadcast_review_queue()
    await _broadcast_review_card(review_item)
    if _EXTERNAL_REVIEW_BROADCAST is not None:
        await _EXTERNAL_REVIEW_BROADCAST(review_item)
    await notify_review_webhook(review_item)


async def create_output_pending_flow(
    request: Request,
    raw_body: bytes,
    source: str,
    decision: dict[str, Any],
    *,
    route: str = "",
    response_text: str = "",
    upstream_snapshot: dict[str, Any] | None = None,
    forward_headers: dict[str, str] | None = None,
    ai_prediction: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist an output-side Stage 3 flow and return the dashboard review item."""
    flow_id = new_flow_id()
    prediction = ai_prediction or {}
    excerpt = response_text[:2000]
    flow = build_flow_record(
        flow_id=flow_id,
        direction="output",
        source=source,
        reason=str(decision.get("reason", "")),
        route=route or request.url.path,
        prompt=excerpt,
        method=request.method,
        path=request.url.path,
        query_string=request.url.query,
        forward_headers=forward_headers or {},
        raw_body=raw_body,
        parsed_body={"direction": "output", "response_excerpt": excerpt},
        decision=decision,
        tool_name="model_output",
        user="",
        attack_type=str(prediction.get("attack_type", "")),
        ai_prediction=prediction,
        upstream_snapshot=upstream_snapshot,
    )
    await save_flow(flow)
    review_item = _review_item_from_flow(flow)
    append_audit_log(
        source,
        "pending_review",
        review_item["reason"],
        {"flow_id": flow_id, "review_id": flow_id, "defense_layer": 3, "direction": "output"},
    )
    await _register_review_item(review_item)
    return review_item


async def create_input_pending_flow(
    request: Request,
    raw_body: bytes,
    source: str,
    decision: dict[str, Any],
    payload: Any,
    *,
    forward_headers: dict[str, str] | None = None,
    ai_prediction: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist an input-side Stage 3 flow and return the dashboard review item."""
    flow_id = new_flow_id()
    prediction = ai_prediction or {}
    route = _extract_route(payload) or request.url.path
    flow = build_flow_record(
        flow_id=flow_id,
        direction="input",
        source=source,
        reason=str(decision.get("reason", "")),
        route=route,
        prompt=_extract_prompt(payload),
        method=request.method,
        path=request.url.path,
        query_string=request.url.query,
        forward_headers=forward_headers or {},
        raw_body=raw_body,
        parsed_body=payload,
        decision=decision,
        tool_name=str(payload.get("tool_name", "")) if isinstance(payload, dict) else "",
        user=_extract_user(payload),
        attack_type=str(prediction.get("attack_type", "")),
        ai_prediction=prediction,
    )
    await save_flow(flow)
    review_item = _review_item_from_flow(flow)
    append_audit_log(
        source,
        "pending_review",
        review_item["reason"],
        {"flow_id": flow_id, "review_id": flow_id, "defense_layer": 3},
    )
    await _register_review_item(review_item)
    return review_item


# Backward-compatible aliases used by older imports.
async def queue_review_request(
    source: str,
    decision: dict[str, Any],
    payload: Any,
    *,
    ai_prediction: dict[str, Any] | None = None,
    request: Request | None = None,
    raw_body: bytes = b"",
    forward_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    if request is None:
        raise ValueError("request is required for stateless Stage 3 flow persistence")
    return await create_input_pending_flow(
        request,
        raw_body,
        source,
        decision,
        payload,
        forward_headers=forward_headers,
        ai_prediction=ai_prediction,
    )


async def queue_output_review(
    source: str,
    decision: dict[str, Any],
    response_text: str,
    *,
    route: str = "",
    ai_prediction: dict[str, Any] | None = None,
    request: Request | None = None,
    raw_body: bytes = b"",
    upstream_snapshot: dict[str, Any] | None = None,
    forward_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    if request is None:
        raise ValueError("request is required for stateless Stage 3 flow persistence")
    return await create_output_pending_flow(
        request,
        raw_body,
        source,
        decision,
        route=route,
        response_text=response_text,
        upstream_snapshot=upstream_snapshot,
        forward_headers=forward_headers,
        ai_prediction=ai_prediction,
    )


async def get_flow_by_id(flow_id: str) -> dict[str, Any] | None:
    return await load_flow(flow_id)


async def _broadcast_review_card(review_item: dict[str, Any]) -> None:
    flow_id = str(review_item.get("flow_id") or review_item.get("id", ""))
    payload = {
        "type": "review_card",
        "flow_id": flow_id,
        "review_id": flow_id,
        "prompt": review_item.get("prompt", ""),
        "reason": review_item.get("reason", ""),
        "tool_name": review_item.get("tool_name", ""),
        "user": review_item.get("user", ""),
        "route": review_item.get("route", ""),
        "attack_type": review_item.get("attack_type", ""),
        "direction": review_item.get("direction", "input"),
        "ai_prediction": review_item.get("ai_prediction", {}),
        "created_at": review_item.get("created_at", ""),
        "status": review_item.get("status", FLOW_STATUS_PENDING),
    }
    dead_clients: list[Any] = []
    for client in list(REVIEW_QUEUE_CLIENTS):
        try:
            await client.send_json(payload)
        except Exception:
            dead_clients.append(client)

    for client in dead_clients:
        REVIEW_QUEUE_CLIENTS.discard(client)


async def relay_review_card(review_item: dict[str, Any]) -> None:
    """Dashboard :8001 relay: broadcast a pushed review card to local WS clients."""
    await _broadcast_review_card(review_item)
    await broadcast_review_queue()


async def mark_flow_rejected(flow_id: str, admin: str = "admin") -> dict[str, Any] | None:
    """Mark a flow rejected in KV and remove it from the in-process queue index."""
    flow = await update_flow(
        flow_id,
        {
            "status": FLOW_STATUS_REJECTED,
            "resolved_at": datetime.now(timezone.utc).isoformat(),
            "resolved_by": admin,
        },
    )
    if flow is None:
        review_item = REVIEW_QUEUE.get(flow_id)
        if review_item is None:
            return None
        flow = dict(review_item)
        flow["status"] = FLOW_STATUS_REJECTED

    review_item = _review_item_from_flow(flow)
    review_item["status"] = FLOW_STATUS_REJECTED
    review_item["resolved_at"] = flow.get("resolved_at", "")
    review_item["resolved_by"] = admin

    append_audit_log(
        review_item["source"],
        "rejected",
        f"review rejected: {review_item['reason']}",
        {"flow_id": flow_id, "review_id": flow_id, "tool_name": review_item.get("tool_name", "")},
    )

    from engine.traffic_predictor import record_prediction_feedback

    record_prediction_feedback(
        review_id=flow_id,
        label="attack",
        prompt=str(review_item.get("prompt", "")),
        attack_type=str(review_item.get("attack_type", "")),
        admin=admin,
    )

    REVIEW_QUEUE.pop(flow_id, None)
    await broadcast_review_queue()
    await _broadcast_review_resolved(flow_id, review_item)
    return review_item


async def mark_flow_approved_metadata(flow_id: str, admin: str = "admin") -> dict[str, Any] | None:
    """Update audit/feedback metadata after a successful allow resume."""
    flow = await load_flow(flow_id)
    if flow is None:
        return None

    review_item = _review_item_from_flow(flow)
    review_item["status"] = "approved"
    review_item["resolved_at"] = datetime.now(timezone.utc).isoformat()
    review_item["resolved_by"] = admin

    append_audit_log(
        review_item["source"],
        "approved",
        f"review approved: {review_item['reason']}",
        {"flow_id": flow_id, "review_id": flow_id, "tool_name": review_item.get("tool_name", "")},
    )

    from engine.traffic_predictor import record_prediction_feedback

    record_prediction_feedback(
        review_id=flow_id,
        label="benign",
        prompt=str(review_item.get("prompt", "")),
        attack_type=str(review_item.get("attack_type", "")),
        admin=admin,
    )

    REVIEW_QUEUE.pop(flow_id, None)
    await broadcast_review_queue()
    await _broadcast_review_resolved(flow_id, review_item)
    return review_item


async def resolve_review(review_id: str, outcome: str, admin: str = "admin") -> dict[str, Any] | None:
    """Legacy resolve endpoint adapter (approve handled via /api/v1/approve resume)."""
    if outcome == "rejected":
        return await mark_flow_rejected(review_id, admin=admin)

    flow = await load_flow(review_id)
    if flow is None:
        return None
    return await mark_flow_approved_metadata(review_id, admin=admin)


async def _broadcast_review_resolved(review_id: str, item: dict[str, Any]) -> None:
    payload = {
        "type": "review_resolved",
        "flow_id": review_id,
        "review_id": review_id,
        "status": item.get("status", ""),
        "item": item,
    }
    dead_clients: list[Any] = []
    for client in list(REVIEW_QUEUE_CLIENTS):
        try:
            await client.send_json(payload)
        except Exception:
            dead_clients.append(client)

    for client in dead_clients:
        REVIEW_QUEUE_CLIENTS.discard(client)


async def handle_review_ws_message(message: dict[str, Any], *, request: Request | None = None) -> dict[str, Any]:
    message_type = str(message.get("type", ""))
    review_id = str(message.get("review_id") or message.get("flow_id", ""))
    admin = str(message.get("admin", "admin"))

    if message_type not in {"approve", "reject"} or not review_id:
        return {"type": "error", "message": "invalid review command"}

    if message_type == "reject":
        denied = await mark_flow_rejected(review_id, admin=admin)
        if denied is None:
            return {"type": "error", "message": "review item not found", "review_id": review_id}
        from engine.flow_store import delete_flow

        await delete_flow(review_id)
        return {
            "type": "review_resolved",
            "flow_id": review_id,
            "review_id": review_id,
            "status": denied["status"],
            "item": denied,
        }

    if request is None:
        resolved = await mark_flow_approved_metadata(review_id, admin=admin)
        if resolved is None:
            return {"type": "error", "message": "review item not found", "review_id": review_id}
        return {
            "type": "review_resolved",
            "flow_id": review_id,
            "review_id": review_id,
            "status": resolved["status"],
            "item": resolved,
        }

    from engine.flow_resume import allow_pending_flow
    from engine.gray_traffic import predict_gray_traffic

    _response, meta = await allow_pending_flow(
        review_id,
        request,
        admin=admin,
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


def clear_review_queue() -> None:
    REVIEW_QUEUE.clear()
    REVIEW_QUEUE_CLIENTS.clear()
