"""Backward-compatible Stage 2 entrypoints; implementation lives in traffic_predictor."""

from __future__ import annotations

from engine.traffic_predictor import (
    ALLOWED_ATTACK_TYPES,
    CRITICAL_CONFIDENCE_THRESHOLD,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    GRAY_CONFIDENCE_LOW,
    SYSTEM_PROMPT,
    TARGET_LATENCY_MS,
    build_traffic_predictor,
    get_feedback_stats,
    get_traffic_predictor,
    normalize_prediction,
    predict_gray_traffic,
    record_prediction_feedback,
    reset_traffic_predictor,
)

__all__ = [
    "ALLOWED_ATTACK_TYPES",
    "CRITICAL_CONFIDENCE_THRESHOLD",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OLLAMA_URL",
    "GRAY_CONFIDENCE_LOW",
    "SYSTEM_PROMPT",
    "TARGET_LATENCY_MS",
    "build_traffic_predictor",
    "get_traffic_predictor",
    "normalize_prediction",
    "predict_gray_traffic",
    "record_prediction_feedback",
    "reset_traffic_predictor",
    "get_feedback_stats",
]
