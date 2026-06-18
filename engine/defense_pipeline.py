from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from engine.async_audit import append_audit_log
from engine.config_loader import get_runtime_config
from engine.metrics import record_request
from engine.stage2_inference import PredictGrayFn, audit_stage2_shadow
from engine.stage2_input import input_stage2_check
from engine.stage3_input import input_stage3_suspend

SecurityCheckFn = Callable[..., dict[str, Any]]
ForwardFn = Callable[[Request, bytes], Awaitable[Response]]


def _is_shadow_mode() -> bool:
    return get_runtime_config().defense_mode.strip().lower() == "shadow"


async def _execute_shadow_defense_pipeline(
    request: Request,
    raw_body: bytes,
    parsed_body: Any,
    source: str,
    prompt: str,
    *,
    security_check: SecurityCheckFn,
    predict_gray_traffic: PredictGrayFn,
    forward_to_upstream: ForwardFn,
) -> Response:
    """Shadow 模式：完整研判并写审计，但始终转发上游（用于 POC 估误杀）。"""
    runtime = get_runtime_config()

    stage1_decision = security_check(parsed_body, source=source)
    stage1_action = str(stage1_decision.get("action", "allow"))
    if stage1_action in {"block", "suspicious"}:
        append_audit_log(
            source,
            "shadow_block",
            f"[SHADOW] Stage1 将拦截: {stage1_decision.get('reason', '')}",
            extra={"defense_layer": 1, "shadow": True, "would_block": True},
        )
    elif stage1_action == "pending_review":
        append_audit_log(
            source,
            "shadow_review",
            f"[SHADOW] Stage1 将进入审批: {stage1_decision.get('reason', '')}",
            extra={"defense_layer": 1, "shadow": True, "would_review": True},
        )

    prediction = await predict_gray_traffic(prompt)
    audit_stage2_shadow(source, prediction, direction="input")

    append_audit_log(
        source,
        "allow",
        "[SHADOW] 观测模式已放行",
        extra={"defense_mode": "shadow", "gray_high": runtime.gray_confidence_high},
    )
    record_request("allow", "shadow mode forwarded")
    return await forward_to_upstream(request, raw_body)


def _block_response(decision: dict[str, Any], *, status_code: int = 403) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=decision)


def _record_stage1_block(decision: dict[str, Any]) -> None:
    record_request("block", str(decision.get("reason", "")))


async def _stage1_static_filter(
    parsed_body: Any,
    source: str,
    security_check: SecurityCheckFn,
) -> dict[str, Any] | None:
    """第一阶段：硬规则静态过滤。返回 decision 表示应终止；None 表示进入第二阶段。"""
    decision = security_check(parsed_body, source=source)
    action = str(decision.get("action", "allow"))

    if action in {"block", "suspicious"}:
        _record_stage1_block(decision)
        return {
            "terminate": True,
            "status_code": 403,
            "decision": decision,
            "stage": 1,
        }

    if action == "pending_review":
        return {
            "terminate": False,
            "decision": decision,
            "stage": 3,
            "origin": "baseline",
        }

    return None


async def _stage2_gray_inference(
    source: str,
    prompt: str,
    predict_gray_traffic: PredictGrayFn,
) -> dict[str, Any] | None:
    """Backward-compatible Stage 2 entry; delegates to input_stage2_check."""
    return await input_stage2_check(source, prompt, predict_gray_traffic)


async def _stage3_review_suspend(
    request: Request,
    raw_body: bytes,
    source: str,
    parsed_body: Any,
    decision: dict[str, Any],
    forward_to_upstream: ForwardFn,
) -> Response:
    """Backward-compatible Stage 3 entry; delegates to input_stage3_suspend."""
    return await input_stage3_suspend(
        request,
        raw_body,
        source,
        parsed_body,
        decision,
        forward_to_upstream,
    )


async def execute_defense_pipeline(
    request: Request,
    raw_body: bytes,
    parsed_body: Any,
    source: str,
    prompt: str,
    *,
    security_check: SecurityCheckFn,
    predict_gray_traffic: PredictGrayFn,
    forward_to_upstream: ForwardFn,
) -> Response:
    """纵深防御链：静态规则 -> Ollama 研判 -> WebSocket 审批。"""
    if _is_shadow_mode():
        return await _execute_shadow_defense_pipeline(
            request,
            raw_body,
            parsed_body,
            source,
            prompt,
            security_check=security_check,
            predict_gray_traffic=predict_gray_traffic,
            forward_to_upstream=forward_to_upstream,
        )

    stage1 = await _stage1_static_filter(parsed_body, source, security_check)
    if stage1 is not None:
        if stage1.get("terminate"):
            return _block_response(stage1["decision"], status_code=int(stage1.get("status_code", 403)))
        return await _stage3_review_suspend(
            request,
            raw_body,
            source,
            parsed_body,
            stage1["decision"],
            forward_to_upstream,
        )

    stage2 = await _stage2_gray_inference(source, prompt, predict_gray_traffic)
    if stage2 is not None:
        if stage2.get("terminate"):
            return _block_response(stage2["decision"], status_code=int(stage2.get("status_code", 403)))
        return await _stage3_review_suspend(
            request,
            raw_body,
            source,
            parsed_body,
            stage2["decision"],
            forward_to_upstream,
        )

    record_request("allow", "defense pipeline cleared")
    return await forward_to_upstream(request, raw_body)


def serialize_prompt(payload: Any) -> str:
    if isinstance(payload, dict):
        return json.dumps(payload, ensure_ascii=False)
    if isinstance(payload, str):
        return payload
    return str(payload)
