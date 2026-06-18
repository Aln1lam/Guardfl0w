"""Stage 2 共享推理调度：Predictor 调用 + 审计 + 指标。"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import Any

from engine.async_audit import append_audit_log
from engine.config_loader import get_runtime_config
from engine.metrics import classify_attack, record_request
from engine.stage2_decision import evaluate_stage2_prediction, stage2_result_to_dict

PredictGrayFn = Callable[[str], Awaitable[dict[str, Any]]]


def _record_stage2_metrics(prediction: dict[str, Any], action: str, reason: str) -> None:
    record_request(action, reason, latency_ms=float(prediction.get("latency_ms", 0.0)))


def _audit_stage2_block(source: str, prediction: dict[str, Any], reason: str, *, direction: str) -> None:
    append_audit_log(
        source,
        "block",
        reason,
        extra={
            "defense_layer": 2,
            "direction": direction,
            "hit_type": classify_attack(str(prediction.get("attack_type", ""))),
            "confidence": prediction.get("confidence"),
            "inference_latency_ms": prediction.get("latency_ms", 0.0),
            "inference_source": prediction.get("source", "unknown"),
            "ai_prediction": prediction,
        },
    )


def audit_stage2_shadow(
    source: str,
    prediction: dict[str, Any],
    *,
    direction: str = "input",
    label_prefix: str = "[SHADOW]",
) -> None:
    """Shadow 模式：记录 Stage 2 将会执行的拦截 / 审批，但不阻断。"""
    runtime = get_runtime_config()
    confidence = float(prediction.get("confidence", 0.0))
    is_attack = bool(prediction.get("is_attack"))
    attack_type = str(prediction.get("attack_type", "Unknown"))
    layer = "output-2" if direction == "output" else 2

    if is_attack and confidence >= runtime.gray_confidence_high:
        append_audit_log(
            source,
            "shadow_block",
            f"{label_prefix} Stage2 将拦截 - {attack_type} (confidence={confidence:.2f})",
            extra={
                "defense_layer": layer,
                "shadow": True,
                "direction": direction,
                "would_block": True,
                "ai_prediction": prediction,
            },
        )
    elif is_attack and runtime.gray_confidence_low <= confidence < runtime.gray_confidence_high:
        append_audit_log(
            source,
            "shadow_review",
            f"{label_prefix} Stage2 将进入审批 - {attack_type} (confidence={confidence:.2f})",
            extra={
                "defense_layer": layer,
                "shadow": True,
                "direction": direction,
                "would_review": True,
                "ai_prediction": prediction,
            },
        )


async def infer_stage2(
    source: str,
    prompt: str,
    predict_gray_traffic: PredictGrayFn,
    *,
    direction: str = "input",
) -> dict[str, Any] | None:
    """Stage 2 统一入口：调用 Predictor 并按阈值返回 pipeline 结果 dict；None 表示放行。"""
    started = time.perf_counter()
    prediction = await predict_gray_traffic(prompt)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    if float(prediction.get("latency_ms", 0.0)) <= 0:
        prediction = {**prediction, "latency_ms": elapsed_ms}

    runtime = get_runtime_config()
    result = evaluate_stage2_prediction(
        prediction,
        gray_low=runtime.gray_confidence_low,
        gray_high=runtime.gray_confidence_high,
    )

    if result is None:
        attack_type = str(prediction.get("attack_type", "Unknown"))
        _record_stage2_metrics(prediction, "allow", f"gray model cleared: {attack_type}")
        return None

    reason = str(result.decision.get("reason", ""))
    if result.terminate:
        _audit_stage2_block(source, prediction, reason, direction=direction)
        _record_stage2_metrics(prediction, "block", reason)
    else:
        _record_stage2_metrics(prediction, "pending_review", reason)

    return stage2_result_to_dict(result)
