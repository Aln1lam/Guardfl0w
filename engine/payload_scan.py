from __future__ import annotations

import base64
import json
import re
from typing import Any

from pydantic import ValidationError

from engine.models import ToolCallContext

BASE64_TEXT_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")


def extract_tool_call(payload: Any) -> ToolCallContext:
    if isinstance(payload, ToolCallContext):
        return payload

    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", errors="ignore")

    if isinstance(payload, str):
        payload = json.loads(payload)

    if isinstance(payload, dict):
        if "tool_name" in payload and "parameters" in payload:
            return ToolCallContext.model_validate(payload)

        nested = payload.get("data") if isinstance(payload.get("data"), dict) else None
        if nested and "tool_name" in nested and "parameters" in nested:
            return ToolCallContext.model_validate(nested)

    raise ValidationError.from_exception_data(
        "ToolCallContext",
        [
            {
                "type": "missing",
                "loc": ("tool_name",),
                "msg": "tool_name and parameters are required",
                "input": payload,
            }
        ],
    )


def flatten_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        flattened: list[str] = []
        for item in value.values():
            flattened.extend(flatten_strings(item))
        return flattened
    if isinstance(value, (list, tuple, set)):
        flattened = []
        for item in value:
            flattened.extend(flatten_strings(item))
        return flattened
    return []


def maybe_decode_base64(text: str) -> str | None:
    compact = "".join(text.split())
    if len(compact) < 8 or not BASE64_TEXT_RE.fullmatch(compact):
        return None

    padding = "=" * (-len(compact) % 4)
    try:
        decoded = base64.b64decode(compact + padding, validate=True)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return None


def contains_sensitive_keywords(text: str, keywords: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(keyword in lowered for keyword in keywords)
