"""Output-side Stage 3: persist held upstream snapshot to KV, return 202."""

from __future__ import annotations

import base64
from typing import Any

from starlette.requests import Request
from starlette.responses import Response

from engine.forward_utils import filter_forward_headers
from engine.metrics import record_request
from engine.review_queue import create_output_pending_flow
from engine.stage3_suspend import build_stage3_pending_response

_HELD_HEADER_KEYS = ("content-type",)


def snapshot_upstream_response(response: Response) -> dict[str, Any]:
    body = response.body
    if isinstance(body, memoryview):
        body = body.tobytes()
    headers = {key: value for key, value in response.headers.items() if key.lower() in _HELD_HEADER_KEYS}
    return {
        "status_code": response.status_code,
        "body_b64": base64.b64encode(bytes(body)).decode("ascii"),
        "headers": headers,
        "media_type": response.media_type or headers.get("content-type"),
    }


def response_from_snapshot(snapshot: dict[str, Any]) -> Response:
    body = base64.b64decode(str(snapshot.get("body_b64", "")))
    headers = dict(snapshot.get("headers") or {})
    return Response(
        content=body,
        status_code=int(snapshot.get("status_code", 200)),
        headers=headers,
        media_type=snapshot.get("media_type") or headers.get("content-type"),
    )


async def output_stage3_suspend(
    request: Request,
    source: str,
    route: str,
    response: Response,
    decision: dict[str, Any],
    response_text: str,
    *,
    raw_body: bytes = b"",
    forward_headers: dict[str, str] | None = None,
) -> Response:
    """Output Stage 3 entry: stateless 202 — approved body served from KV snapshot."""
    ai_prediction = decision.get("ai_prediction") if isinstance(decision.get("ai_prediction"), dict) else None
    snapshot = snapshot_upstream_response(response)
    review_item = await create_output_pending_flow(
        request,
        raw_body,
        source,
        decision,
        route=route,
        response_text=response_text,
        upstream_snapshot=snapshot,
        forward_headers=forward_headers or filter_forward_headers(request),
        ai_prediction=ai_prediction,
    )

    record_request("pending_review", str(decision.get("reason", "")))
    return build_stage3_pending_response(
        review_item,
        decision,
        direction="output",
        route=route,
    )
