from __future__ import annotations

from engine.stage1_input import input_stage1_check


def security_check(payload, source: str = "unknown"):
    """Backward-compatible Stage 1 entrypoint."""
    return input_stage1_check(payload, source=source)
