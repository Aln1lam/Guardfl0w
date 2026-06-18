"""Stage 1 共享文本扫描：硬规则 + 可选语义匹配。"""

from __future__ import annotations

from typing import TYPE_CHECKING

from engine.stage1_rules import Stage1Hit, evaluate_text_rules

if TYPE_CHECKING:
    from engine.semantic import SemanticMatch, SemanticMatcher

SEMANTIC_BLOCK_THRESHOLD = 0.82
SEMANTIC_REVIEW_THRESHOLD = 0.70


def semantic_match_to_hit(match: SemanticMatch) -> Stage1Hit | None:
    if not match.matched:
        return None
    if match.score >= SEMANTIC_BLOCK_THRESHOLD:
        return Stage1Hit(
            action="block",
            reason=f"blocked semantic rule ({match.label}, score={match.score:.2f})",
            rule_id=f"semantic_{match.label}",
            category=match.label,
        )
    if match.score >= SEMANTIC_REVIEW_THRESHOLD:
        return Stage1Hit(
            action="pending_review",
            reason=f"pending review semantic ({match.label}, score={match.score:.2f})",
            rule_id=f"semantic_{match.label}",
            category=match.label,
        )
    return None


def scan_text_stage1(
    text: str,
    rulebook: dict,
    *,
    semantic_matcher: SemanticMatcher | None = None,
) -> Stage1Hit | None:
    """共享 Stage 1 文本扫描：关键词/正则 → 语义灰标。"""
    hit = evaluate_text_rules(text, rulebook)
    if hit is not None:
        return hit

    if semantic_matcher is None:
        return None

    return semantic_match_to_hit(semantic_matcher.match(text))
