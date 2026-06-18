"""Input-side Stage 3: persist flow to KV, notify webhook, return 202."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from starlette.requests import Request
from starlette.responses import Response

from engine.forward_utils import filter_forward_headers
from engine.metrics import record_request
from engine.review_queue import create_input_pending_flow
from engine.stage3_suspend import build_stage3_pending_response

ForwardFn = Callable[[Request, bytes], Awaitable[Response]]


async def input_stage3_suspend(
    request: Request,
    raw_body: bytes,
    source: str,
    parsed_body: Any,
    decision: dict[str, Any],
    forward_to_upstream: ForwardFn,
    *,
    forward_headers: dict[str, str] | None = None,
) -> Response:
    """Input Stage 3 entry: stateless 202 — upstream forward happens on /api/v1/approve."""
    del forward_to_upstream  # resume path performs the actual upstream forward

    ai_prediction = decision.get("ai_prediction") if isinstance(decision.get("ai_prediction"), dict) else None
    review_item = await create_input_pending_flow(
        request,
        raw_body,
        source,
        decision,
        parsed_body,
        forward_headers=forward_headers or filter_forward_headers(request),
        ai_prediction=ai_prediction,
    )

    record_request("pending_review", str(decision.get("reason", "")))
    user = ""
    attack_type = ""
    if isinstance(parsed_body, dict):
        user = str(parsed_body.get("user", ""))
    if isinstance(ai_prediction, dict):
        attack_type = str(ai_prediction.get("attack_type", ""))

    return build_stage3_pending_response(
        review_item,
        decision,
        direction="input",
        user=user,
        attack_type=attack_type,
    )
