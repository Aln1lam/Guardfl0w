"""Output 侧 Stage 2：对模型响应做语义研判。"""

from __future__ import annotations

from typing import Any

from engine.stage2_inference import PredictGrayFn, infer_stage2


async def output_stage2_check(
    source: str,
    prompt: str,
    predict_gray_traffic: PredictGrayFn,
) -> dict[str, Any] | None:
    """Output Stage 2 统一入口。"""
    return await infer_stage2(source, prompt, predict_gray_traffic, direction="output")
