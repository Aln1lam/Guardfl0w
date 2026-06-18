"""Stateless Stage 3 flow persistence and webhook notification."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

import httpx

from engine.config_loader import get_redis_settings, get_runtime_config
from engine.kv_store import get_kv_store

FLOW_STATUS_PENDING = "pending_review"
FLOW_STATUS_APPROVED = "approved"
FLOW_STATUS_REJECTED = "rejected"


def _flow_key(flow_id: str) -> str:
    prefix = get_redis_settings().flow_key_prefix
    return f"{prefix}{flow_id}"


def _flow_ttl_seconds() -> int:
    return int(get_redis_settings().flow_ttl_seconds)


def new_flow_id() -> str:
    return uuid4().hex


def encode_raw_body(raw_body: bytes) -> str:
    return base64.b64encode(raw_body).decode("ascii")


def decode_raw_body(encoded: str) -> bytes:
    return base64.b64decode(encoded)


async def save_flow(flow: dict[str, Any]) -> None:
    """Persist a pending flow snapshot with TTL."""
    store = get_kv_store()
    flow_id = str(flow["flow_id"])
    ttl = _flow_ttl_seconds()
    await store.set(_flow_key(flow_id), json.dumps(flow, ensure_ascii=False), expire=ttl)


async def load_flow(flow_id: str) -> dict[str, Any] | None:
    """Load a flow snapshot; returns ``None`` when missing or expired."""
    store = get_kv_store()
    raw = await store.get(_flow_key(flow_id))
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


async def update_flow(flow_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
    """Merge *updates* into an existing flow and re-save with TTL refresh."""
    flow = await load_flow(flow_id)
    if flow is None:
        return None
    flow.update(updates)
    await save_flow(flow)
    return flow


async def delete_flow(flow_id: str) -> None:
    """Remove a flow record (best-effort; local store uses empty sentinel)."""
    store = get_kv_store()
    await store.set(_flow_key(flow_id), "", expire=1)


async def notify_review_webhook(flow_item: dict[str, Any]) -> None:
    """POST an async notification to the configured review webhook URL."""
    webhook_url = get_runtime_config().review_webhook_url.strip()
    if not webhook_url:
        return

    payload = {
        "flow_id": flow_item.get("flow_id") or flow_item.get("id"),
        "route": flow_item.get("route", ""),
        "reason": flow_item.get("reason", ""),
        "created_at": flow_item.get("created_at", ""),
        "prompt": flow_item.get("prompt", ""),
        "direction": flow_item.get("direction", "input"),
        "tool_name": flow_item.get("tool_name", ""),
        "user": flow_item.get("user", ""),
        "attack_type": flow_item.get("attack_type", ""),
        "status": flow_item.get("status", FLOW_STATUS_PENDING),
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(webhook_url, json=payload)
    except Exception:
        # Webhook delivery must never block or fail the gateway hot path.
        return


def build_flow_record(
    *,
    flow_id: str,
    direction: str,
    source: str,
    reason: str,
    route: str,
    prompt: str,
    method: str,
    path: str,
    query_string: str,
    forward_headers: dict[str, str],
    raw_body: bytes,
    parsed_body: Any,
    decision: dict[str, Any],
    tool_name: str = "",
    user: str = "",
    attack_type: str = "",
    ai_prediction: dict[str, Any] | None = None,
    upstream_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a serializable flow document ready for KV storage."""
    now = datetime.now(timezone.utc).isoformat()
    record: dict[str, Any] = {
        "flow_id": flow_id,
        "id": flow_id,
        "status": FLOW_STATUS_PENDING,
        "direction": direction,
        "source": source,
        "reason": reason,
        "route": route,
        "prompt": prompt,
        "method": method,
        "path": path,
        "query_string": query_string,
        "forward_headers": forward_headers,
        "raw_body_b64": encode_raw_body(raw_body),
        "parsed_body": parsed_body,
        "decision": decision,
        "tool_name": tool_name,
        "user": user,
        "attack_type": attack_type,
        "ai_prediction": ai_prediction or {},
        "created_at": now,
    }
    if upstream_snapshot is not None:
        record["upstream_snapshot"] = upstream_snapshot
    return record
