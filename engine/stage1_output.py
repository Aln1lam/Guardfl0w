"""Output 侧 Stage 1：复用 stage1_rules 共享规则引擎。"""

from __future__ import annotations

from engine.async_audit import append_audit_log
from engine.config_loader import get_security_config
from engine.models import SecurityDecision
from engine.semantic import SemanticMatcher
from engine.stage1_rules import Stage1Hit, adapt_output_hit, build_output_rulebook, evaluate_output_stage1_rules
from engine.stage1_scan import semantic_match_to_hit

_SEMANTIC_MATCHER = SemanticMatcher()


def _decision_from_hit(hit: Stage1Hit) -> dict[str, str]:
    return SecurityDecision(action=hit.action, reason=hit.reason).model_dump()


def _audit_hit(source: str, hit: Stage1Hit) -> None:
    append_audit_log(
        source,
        hit.action if hit.action in {"block", "pending_review"} else "allow",
        hit.reason,
        extra={
            "stage": 1,
            "rule_id": hit.rule_id,
            "category": hit.category,
            "direction": "output",
        },
    )


def output_stage1_check(response_text: str, *, source: str = "unknown") -> dict[str, str]:
    """Output Stage 1 统一入口。"""
    if not response_text.strip():
        return SecurityDecision(action="allow", reason="empty output").model_dump()

    rulebook = build_output_rulebook(get_security_config())
    hit = evaluate_output_stage1_rules(response_text, rulebook)
    if hit is None:
        semantic_hit = semantic_match_to_hit(_SEMANTIC_MATCHER.match(response_text))
        if semantic_hit is not None:
            hit = adapt_output_hit(semantic_hit)
    if hit is not None:
        _audit_hit(source, hit)
        return _decision_from_hit(hit)

    reason = "output static check passed"
    append_audit_log(source, "allow", reason, extra={"stage": 1, "direction": "output"})
    return SecurityDecision(action="allow", reason=reason).model_dump()
