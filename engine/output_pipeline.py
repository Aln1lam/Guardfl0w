from __future__ import annotations

from starlette.requests import Request
from starlette.responses import Response

from engine.async_audit import append_audit_log
from engine.config_loader import get_runtime_config
from engine.defense_pipeline import _block_response, _record_stage1_block
from engine.output_guard import (
    build_output_prompt,
    extract_response_text,
    output_security_check,
    should_inspect_response,
)
from engine.stage2_inference import PredictGrayFn, audit_stage2_shadow
from engine.stage2_output import output_stage2_check
from engine.stage3_output import output_stage3_suspend


def _is_output_guard_enabled() -> bool:
    runtime = get_runtime_config()
    return bool(runtime.output_guard_enabled)


async def _execute_output_shadow(
    request: Request,
    source: str,
    route: str,
    response: Response,
    response_text: str,
    predict_gray_traffic: PredictGrayFn,
) -> Response:
    stage1 = output_security_check(response_text, source=source)
    action = str(stage1.get("action", "allow"))
    if action in {"block", "suspicious"}:
        append_audit_log(
            source,
            "shadow_block",
            f"[SHADOW][Output] Stage1 将拦截: {stage1.get('reason', '')}",
            extra={"defense_layer": "output-1", "shadow": True, "direction": "output"},
        )
    elif action == "pending_review":
        append_audit_log(
            source,
            "shadow_review",
            f"[SHADOW][Output] Stage1 将进入审批: {stage1.get('reason', '')}",
            extra={"defense_layer": "output-1", "shadow": True, "direction": "output"},
        )

    prompt = build_output_prompt(response_text, route=route)
    prediction = await predict_gray_traffic(prompt)
    audit_stage2_shadow(source, prediction, direction="output", label_prefix="[SHADOW][Output]")

    append_audit_log(
        source,
        "allow",
        "[SHADOW][Output] 观测模式已原样返回上游响应",
        extra={"defense_mode": "shadow", "direction": "output"},
    )
    return response


async def guard_upstream_response(
    request: Request,
    upstream_response: Response,
    *,
    source: str,
    route: str,
    predict_gray_traffic: PredictGrayFn,
) -> Response:
    """Output Guard：在上游响应返回客户端前执行 Stage1/2/3。"""
    if not _is_output_guard_enabled():
        return upstream_response

    content_type = upstream_response.headers.get("content-type")
    if not should_inspect_response(status_code=upstream_response.status_code, content_type=content_type):
        return upstream_response

    body = upstream_response.body
    if isinstance(body, memoryview):
        body = body.tobytes()
    response_text = extract_response_text(body, content_type)
    if not response_text.strip():
        return upstream_response

    runtime = get_runtime_config()
    if runtime.defense_mode.strip().lower() == "shadow":
        return await _execute_output_shadow(
            request,
            source,
            route,
            upstream_response,
            response_text,
            predict_gray_traffic,
        )

    stage1_decision = output_security_check(response_text, source=source)
    stage1_action = str(stage1_decision.get("action", "allow"))
    if stage1_action in {"block", "suspicious"}:
        _record_stage1_block(stage1_decision)
        append_audit_log(
            source,
            "block",
            f"[Output] {stage1_decision.get('reason', '')}",
            extra={"defense_layer": "output-1", "direction": "output", "hit_type": "data_exfiltration"},
        )
        return _block_response(
            {
                "action": "block",
                "direction": "output",
                "reason": stage1_decision.get("reason", ""),
                "defense_layer": "output-1",
            }
        )
    if stage1_action == "pending_review":
        return await output_stage3_suspend(
            request,
            source,
            route,
            upstream_response,
            stage1_decision,
            response_text,
        )

    output_prompt = build_output_prompt(response_text, route=route)
    output_source = f"{source}:output"
    stage2 = await output_stage2_check(output_source, output_prompt, predict_gray_traffic)
    if stage2 is not None:
        decision = dict(stage2.get("decision", {}))
        decision["direction"] = "output"
        if stage2.get("terminate"):
            reason = str(decision.get("reason", ""))
            append_audit_log(
                source,
                "block",
                f"[Output] {reason}",
                extra={
                    "defense_layer": "output-2",
                    "direction": "output",
                    "ai_prediction": decision.get("ai_prediction"),
                },
            )
            return _block_response(decision, status_code=int(stage2.get("status_code", 403)))
        return await output_stage3_suspend(
            request,
            source,
            route,
            upstream_response,
            decision,
            response_text,
        )

    append_audit_log(
        source,
        "allow",
        "[Output] response cleared",
        extra={"defense_layer": "output", "direction": "output"},
    )
    return upstream_response
