"""上游响应（Output）文本抽取与 Stage 1 兼容入口。"""

from __future__ import annotations

import json
from typing import Any

from engine.stage1_output import output_stage1_check


def _flatten_response_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        collected: list[str] = []
        for key in ("answer", "text", "output", "message", "content", "result", "thought"):
            item = value.get(key)
            if isinstance(item, str) and item.strip():
                collected.append(item)
        for item in value.values():
            collected.extend(_flatten_response_strings(item))
        return collected
    if isinstance(value, list):
        collected = []
        for item in value:
            collected.extend(_flatten_response_strings(item))
        return collected
    return []


def extract_response_text(body: bytes, content_type: str | None = None) -> str:
    """从 Dify / JSON / 纯文本上游响应中提取可审计文本。"""
    if not body:
        return ""

    raw = body.decode("utf-8", errors="ignore")
    if not raw.strip():
        return ""

    lowered_type = (content_type or "").lower()
    if "json" in lowered_type or raw.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
            fragments = _flatten_response_strings(parsed)
            if fragments:
                return "\n".join(fragments)[:8000]
        except json.JSONDecodeError:
            pass

    return raw[:8000]


def build_output_prompt(response_text: str, *, route: str = "") -> str:
    clipped = response_text[:4000]
    prefix = f"route:{route}\n" if route else ""
    return f"{prefix}Classify this model output:\n{clipped}"


def should_inspect_response(*, status_code: int, content_type: str | None) -> bool:
    if status_code < 200 or status_code >= 300:
        return False
    lowered = (content_type or "").lower()
    if "event-stream" in lowered or "octet-stream" in lowered:
        return False
    return True


def output_security_check(response_text: str, *, source: str = "unknown") -> dict[str, str]:
    """Backward-compatible Output Stage 1 entrypoint."""
    return output_stage1_check(response_text, source=source)
