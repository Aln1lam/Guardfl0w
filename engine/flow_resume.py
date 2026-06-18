"""Resume or reject stateless Stage 3 flows stored in KV."""

from __future__ import annotations

from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from engine.flow_store import FLOW_STATUS_PENDING, decode_raw_body, delete_flow, load_flow
from engine.forward_utils import build_upstream_url, filter_response_headers
from engine.output_pipeline import guard_upstream_response
from engine.review_queue import mark_flow_approved_metadata, mark_flow_rejected
from engine.stage2_inference import PredictGrayFn
from engine.stage3_output import response_from_snapshot


async def deny_pending_flow(flow_id: str, *, admin: str = "admin") -> dict[str, Any] | None:
    review_item = await mark_flow_rejected(flow_id, admin=admin)
    if review_item is None:
        return None
    await delete_flow(flow_id)
    return {
        "status": "rejected",
        "flow_id": flow_id,
        "action": "deny",
        "review_id": flow_id,
        "item": review_item,
    }


async def allow_pending_flow(
    flow_id: str,
    request: Request,
    *,
    admin: str = "admin",
    predict_gray_traffic: PredictGrayFn | None = None,
) -> tuple[Response | JSONResponse, dict[str, Any]] | tuple[None, dict[str, Any]]:
    flow = await load_flow(flow_id)
    if flow is None:
        return None, {"type": "error", "message": "flow not found", "flow_id": flow_id}

    if str(flow.get("status", FLOW_STATUS_PENDING)) != FLOW_STATUS_PENDING:
        return None, {
            "type": "error",
            "message": "flow is not pending",
            "flow_id": flow_id,
            "status": flow.get("status"),
        }

    direction = str(flow.get("direction", "input"))
    source = str(flow.get("source", "unknown"))

    if direction == "output":
        snapshot = flow.get("upstream_snapshot")
        if not isinstance(snapshot, dict):
            return None, {"type": "error", "message": "missing upstream snapshot", "flow_id": flow_id}
        upstream_response = response_from_snapshot(snapshot)
        review_item = await mark_flow_approved_metadata(flow_id, admin=admin)
        await delete_flow(flow_id)
        meta = {
            "status": "approved",
            "flow_id": flow_id,
            "action": "allow",
            "review_id": flow_id,
            "direction": "output",
            "item": review_item,
        }
        return upstream_response, meta

    client: httpx.AsyncClient = request.app.state.upstream_client
    raw_body = decode_raw_body(str(flow.get("raw_body_b64", "")))
    upstream_target = build_upstream_url(
        path=str(flow.get("path", "/")),
        query_string=str(flow.get("query_string", "")),
    )
    headers = dict(flow.get("forward_headers") or {})
    method = str(flow.get("method", "POST"))

    try:
        upstream_http = await client.request(
            method=method,
            url=upstream_target,
            content=raw_body,
            headers=headers,
        )
    except httpx.HTTPError as exc:
        return None, {
            "type": "error",
            "message": f"upstream forward failed: {exc}",
            "flow_id": flow_id,
            "upstream_target": upstream_target,
        }

    upstream_response = Response(
        content=upstream_http.content,
        status_code=upstream_http.status_code,
        headers=filter_response_headers(dict(upstream_http.headers)),
        media_type=upstream_http.headers.get("content-type"),
    )

    if predict_gray_traffic is not None:
        upstream_response = await guard_upstream_response(
            request,
            upstream_response,
            source=source,
            route=str(flow.get("route", flow.get("path", ""))),
            predict_gray_traffic=predict_gray_traffic,
        )

    review_item = await mark_flow_approved_metadata(flow_id, admin=admin)
    await delete_flow(flow_id)

    meta = {
        "status": "approved",
        "flow_id": flow_id,
        "action": "allow",
        "review_id": flow_id,
        "direction": "input",
        "upstream_status": upstream_response.status_code,
        "item": review_item,
    }
    return upstream_response, meta
