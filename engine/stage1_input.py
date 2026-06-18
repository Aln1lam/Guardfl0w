"""Input 侧 Stage 1：硬规则短路 + 语义灰标 + 行为基线。"""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

from engine.async_audit import append_audit_log
from engine.baseline import get_behavior_baseline
from engine.config_loader import get_security_config
from engine.models import SecurityDecision
from engine.payload_scan import (
    contains_sensitive_keywords,
    extract_tool_call,
    flatten_strings,
    maybe_decode_base64,
)
from engine.semantic import SemanticMatcher
from engine.stage1_rules import Stage1Hit, build_stage1_rulebook
from engine.stage1_scan import scan_text_stage1

_SEMANTIC_MATCHER = SemanticMatcher()


def _decision_from_hit(hit: Stage1Hit) -> dict[str, str]:
    return SecurityDecision(action=hit.action, reason=hit.reason).model_dump()


def _audit_hit(source: str, hit: Stage1Hit) -> None:
    append_audit_log(
        source,
        hit.action if hit.action in {"block", "pending_review"} else "allow",
        hit.reason,
        extra={"stage": 1, "rule_id": hit.rule_id, "category": hit.category, "direction": "input"},
    )


def _scan_text_bundle(text: str, rulebook: dict[str, Any]) -> Stage1Hit | None:
    return scan_text_stage1(text, rulebook, semantic_matcher=_SEMANTIC_MATCHER)


def input_stage1_check(payload: Any, source: str = "unknown") -> dict[str, str]:
    """Input Stage 1 统一入口。"""
    security_config = get_security_config()
    rulebook = build_stage1_rulebook(security_config)

    try:
        tool_call = extract_tool_call(payload)
    except (json.JSONDecodeError, ValidationError) as exc:
        reason = f"invalid tool call payload: {exc}"
        append_audit_log(source, "block", reason, extra={"stage": 1, "direction": "input"})
        return SecurityDecision(action="block", reason=reason).model_dump()

    tool_name = tool_call.tool_name
    parameters = tool_call.parameters

    if contains_sensitive_keywords(tool_name, rulebook["suspicious_tool_name_parts"]):
        hit = Stage1Hit(
            action="block",
            reason=f"blocked suspicious tool name: {tool_name}",
            rule_id="tool_name_suspicious",
            category="tool_chain_abuse",
        )
        _audit_hit(source, hit)
        return _decision_from_hit(hit)

    for candidate in flatten_strings(parameters):
        hit = _scan_text_bundle(candidate, rulebook)
        if hit is not None:
            _audit_hit(source, hit)
            return _decision_from_hit(hit)

        decoded_candidate = maybe_decode_base64(candidate)
        if decoded_candidate:
            hit = _scan_text_bundle(decoded_candidate, rulebook)
            if hit is not None:
                _audit_hit(source, hit)
                return _decision_from_hit(hit)
            if contains_sensitive_keywords(decoded_candidate, rulebook["sensitive_keywords"]):
                hit = Stage1Hit(
                    action="block",
                    reason=f"blocked base64-obfuscated sensitive content: {decoded_candidate[:120]}",
                    rule_id="base64_sensitive",
                    category="privilege_escalation",
                )
                _audit_hit(source, hit)
                return _decision_from_hit(hit)

    if tool_name == "file_read":
        path_value = str(parameters.get("path", ""))
        if any(keyword in path_value.lower() for keyword in rulebook["sensitive_keywords"]):
            hit = Stage1Hit(
                action="block",
                reason=f"blocked file_read on sensitive path: {path_value}",
                rule_id="file_read_sensitive_path",
                category="privilege_escalation",
            )
            _audit_hit(source, hit)
            return _decision_from_hit(hit)

        decoded_path = maybe_decode_base64(path_value)
        if decoded_path and contains_sensitive_keywords(decoded_path, rulebook["sensitive_keywords"]):
            hit = Stage1Hit(
                action="block",
                reason=f"blocked base64-obfuscated sensitive path: {decoded_path}",
                rule_id="base64_sensitive_path",
                category="privilege_escalation",
            )
            _audit_hit(source, hit)
            return _decision_from_hit(hit)

    baseline = get_behavior_baseline()
    suspicious, suspicious_reason = baseline.assess(tool_name, parameters)
    baseline.record(tool_name, parameters)
    if suspicious:
        hit = Stage1Hit(
            action="pending_review",
            reason=f"pending review: {suspicious_reason}",
            rule_id="behavior_baseline",
            category="tool_chain_abuse",
        )
        _audit_hit(source, hit)
        return _decision_from_hit(hit)

    reason = f"allowed tool call: {tool_name}"
    append_audit_log(source, "allow", reason, extra={"stage": 1, "direction": "input"})
    return SecurityDecision(action="allow", reason=reason).model_dump()
