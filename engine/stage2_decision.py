"""Stage 2 共享阈值判定：将 Predictor 输出映射为 block / review / allow。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Stage2Result:
    terminate: bool
    status_code: int
    decision: dict[str, Any]
    stage: int
    origin: str = "gray_model"


def evaluate_stage2_prediction(
    prediction: dict[str, Any],
    *,
    gray_low: float,
    gray_high: float,
) -> Stage2Result | None:
    """根据置信度阈值判定 Stage 2 动作；None 表示放行进入上游。"""
    confidence = float(prediction.get("confidence", 0.0))
    attack_type = str(prediction.get("attack_type", "Unknown"))
    is_attack = bool(prediction.get("is_attack"))

    if is_attack and confidence >= gray_high:
        reason = f"[CRITICAL] 智能研判拦截 - {attack_type} (confidence={confidence:.2f})"
        return Stage2Result(
            terminate=True,
            status_code=403,
            decision={
                "action": "block",
                "reason": reason,
                "ai_prediction": prediction,
            },
            stage=2,
        )

    if is_attack and gray_low <= confidence < gray_high:
        reason = f"[WARNING] 多态灰色流量 - {attack_type} 需人工复核 (confidence={confidence:.2f})"
        return Stage2Result(
            terminate=False,
            status_code=202,
            decision={
                "action": "pending_review",
                "reason": reason,
                "ai_prediction": prediction,
                "defense_layer": 3,
            },
            stage=3,
            origin="gray_model",
        )

    return None


def stage2_result_to_dict(result: Stage2Result) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "terminate": result.terminate,
        "decision": result.decision,
        "stage": result.stage,
        "origin": result.origin,
    }
    if result.terminate:
        payload["status_code"] = result.status_code
    return payload
