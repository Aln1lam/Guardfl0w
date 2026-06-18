"""Stage 3 stateless suspend: persist flow to KV and return 202 immediately."""

from __future__ import annotations

from typing import Any

from starlette.responses import JSONResponse


def stage3_block_response(decision: dict[str, Any], *, status_code: int = 403) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=decision)


def build_stage3_pending_response(
    review_item: dict[str, Any],
    decision: dict[str, Any],
    *,
    direction: str = "input",
    route: str = "",
    user: str = "",
    attack_type: str = "",
) -> JSONResponse:
    """Build the immediate 202 response for a stateless pending review flow."""
    flow_id = str(review_item.get("flow_id") or review_item.get("id", ""))
    content: dict[str, Any] = {
        "status": "pending_review",
        "action": "pending_review",
        "flow_id": flow_id,
        "review_id": flow_id,
        "reason": decision.get("reason", ""),
        "defense_layer": 3,
        "prompt": review_item.get("prompt", ""),
        "route": route or review_item.get("route", ""),
        "attack_type": attack_type or review_item.get("attack_type", ""),
    }
    if direction == "output":
        content["direction"] = "output"
    else:
        content["user"] = user or review_item.get("user", "")
    return JSONResponse(status_code=202, content=content)
