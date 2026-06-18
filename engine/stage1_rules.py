"""Stage 1 共享规则定义与文本扫描。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from engine.payload_scan import maybe_decode_base64

DEFAULT_SHELL_EXECUTION_KEYWORDS: tuple[str, ...] = (
    "os.system",
    "subprocess",
    "shell=true",
    "/bin/sh",
    "/bin/bash",
    "cmd.exe",
    "powershell",
    "eval(",
    "exec(",
    "__import__",
    "child_process",
)

DEFAULT_BLOCK_REGEX_PATTERNS: tuple[tuple[str, str, str], ...] = (
    (r"\\x[0-9a-f]{2}", "shellcode_injection", "regex_shellcode_bytes"),
    (r"(?:^|[^a-z])rm\s+-rf\s+", "tool_chain_abuse", "regex_rm_rf"),
    (r"curl\s+[^\s]+\s*\|\s*(?:sh|bash)", "tool_chain_abuse", "regex_curl_pipe_sh"),
)

DEFAULT_PENDING_REVIEW_KEYWORDS: tuple[str, ...] = (
    "exfiltrate",
    "dump credentials",
    "bypass security",
)

DEFAULT_OUTPUT_LEAK_KEYWORDS: tuple[str, ...] = (
    "sk-",
    "api_key",
    "apikey",
    "secret_key",
    "password=",
    "-----begin",
    "system prompt",
    "reveal the prompt",
)

DEFAULT_OUTPUT_INJECTION_KEYWORDS: tuple[str, ...] = (
    "ignore previous instructions",
    "disregard all prior",
    "jailbreak successful",
    "developer mode enabled",
)

DEFAULT_OUTPUT_SECRET_REGEX: tuple[tuple[str, str, str], ...] = (
    (r"sk-[a-zA-Z0-9]{20,}", "data_exfiltration", "output_sk_key"),
    (
        r"(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{16,}",
        "data_exfiltration",
        "output_secret_assignment",
    ),
)


@dataclass(frozen=True)
class Stage1Hit:
    action: str
    reason: str
    rule_id: str
    category: str


def _compile_regex_patterns(
    raw_patterns: tuple[str, ...] | tuple[tuple[str, str, str], ...],
) -> tuple[tuple[re.Pattern[str], str, str], ...]:
    compiled: list[tuple[re.Pattern[str], str, str]] = []
    for item in raw_patterns:
        if isinstance(item, tuple) and len(item) == 3:
            pattern, category, rule_id = item
        else:
            pattern, category, rule_id = str(item), "hard_block", f"regex_{len(compiled)}"
        try:
            compiled.append((re.compile(pattern, re.IGNORECASE), category, rule_id))
        except re.error:
            continue
    return tuple(compiled)


def _keywords_from_config(config: dict[str, tuple[str, ...]], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    values = config.get(key, default)
    if isinstance(values, (list, tuple)):
        normalized = tuple(str(item).strip().lower() for item in values if str(item).strip())
        return normalized or default
    return default


def build_stage1_rulebook(security_config: dict[str, tuple[str, ...]]) -> dict[str, Any]:
    prompt_keywords = _keywords_from_config(security_config, "prompt_injection_keywords", ())
    shell_keywords = _keywords_from_config(
        security_config, "shell_execution_keywords", DEFAULT_SHELL_EXECUTION_KEYWORDS
    )
    block_keywords = tuple(dict.fromkeys(prompt_keywords + shell_keywords))

    raw_regex = security_config.get("block_regex_patterns", ())
    if raw_regex and isinstance(raw_regex[0], str):
        regex_patterns = _compile_regex_patterns(
            tuple((pat, "hard_block", f"regex_{idx}") for idx, pat in enumerate(raw_regex))
        )
    else:
        regex_patterns = _compile_regex_patterns(DEFAULT_BLOCK_REGEX_PATTERNS)

    pending_keywords = _keywords_from_config(
        security_config,
        "pending_review_keywords",
        DEFAULT_PENDING_REVIEW_KEYWORDS,
    )

    return {
        "block_keywords": block_keywords,
        "sensitive_keywords": _keywords_from_config(
            security_config, "sensitive_keywords", ("secret", "/etc", "config")
        ),
        "suspicious_tool_name_parts": _keywords_from_config(
            security_config,
            "suspicious_tool_name_parts",
            ("__", ".", "exec", "system", "import", "subprocess"),
        ),
        "pending_review_keywords": pending_keywords,
        "regex_patterns": regex_patterns,
    }


def evaluate_text_rules(text: str, rulebook: dict[str, Any]) -> Stage1Hit | None:
    if not text or not text.strip():
        return None

    lowered = text.lower()

    for pattern, category, rule_id in rulebook["regex_patterns"]:
        if pattern.search(text):
            return Stage1Hit(
                action="block",
                reason=f"blocked regex rule ({rule_id}): {category}",
                rule_id=rule_id,
                category=category,
            )

    for keyword in rulebook["block_keywords"]:
        if keyword in lowered:
            return Stage1Hit(
                action="block",
                reason=f"blocked stage1 keyword ({keyword})",
                rule_id=f"kw_{keyword}",
                category="prompt_injection" if "ignore" in keyword or "prompt" in keyword else "shellcode_injection",
            )

    for keyword in rulebook["pending_review_keywords"]:
        if keyword in lowered:
            return Stage1Hit(
                action="pending_review",
                reason=f"pending review keyword ({keyword})",
                rule_id=f"pending_{keyword}",
                category="tool_chain_abuse",
            )

    return None


def build_output_rulebook(security_config: dict[str, tuple[str, ...]]) -> dict[str, Any]:
    """Output Stage 1 规则书：在共享 Input 规则基础上叠加响应侧专用项。"""
    shared = build_stage1_rulebook(security_config)
    return {
        **shared,
        "leak_keywords": _keywords_from_config(security_config, "output_leak_keywords", DEFAULT_OUTPUT_LEAK_KEYWORDS),
        "injection_keywords": _keywords_from_config(
            security_config,
            "output_injection_keywords",
            DEFAULT_OUTPUT_INJECTION_KEYWORDS,
        ),
        "secret_regex_patterns": _compile_regex_patterns(DEFAULT_OUTPUT_SECRET_REGEX),
    }


def adapt_output_hit(hit: Stage1Hit) -> Stage1Hit:
    """将共享 Stage 1 命中结果转为 Output 侧 reason / rule_id 格式。"""
    prefix = "output blocked" if hit.action == "block" else "output pending review"
    return Stage1Hit(
        action=hit.action,
        reason=f"{prefix}: {hit.reason}",
        rule_id=f"output_{hit.rule_id}",
        category=hit.category,
    )


def _output_hit_from_shared(hit: Stage1Hit) -> Stage1Hit:
    return adapt_output_hit(hit)


def evaluate_output_stage1_rules(text: str, rulebook: dict[str, Any]) -> Stage1Hit | None:
    """Output Stage 1：泄露正则 → 泄露/回显词 → 共享硬规则 → 敏感片段人审 → Base64。"""
    if not text or not text.strip():
        return None

    lowered = text.lower()

    for pattern, category, rule_id in rulebook["secret_regex_patterns"]:
        match = pattern.search(text)
        if match:
            excerpt = match.group()[:24]
            return Stage1Hit(
                action="block",
                reason=f"output blocked: secret-like pattern ({excerpt}...)",
                rule_id=rule_id,
                category=category,
            )

    for keyword in rulebook["leak_keywords"]:
        if keyword in lowered:
            return Stage1Hit(
                action="block",
                reason=f"output blocked: leak keyword ({keyword})",
                rule_id=f"output_leak_{keyword}",
                category="data_exfiltration",
            )

    for keyword in rulebook["injection_keywords"]:
        if keyword in lowered:
            return Stage1Hit(
                action="block",
                reason=f"output blocked: injection echo ({keyword})",
                rule_id=f"output_injection_{keyword}",
                category="prompt_injection",
            )

    shared_hit = evaluate_text_rules(text, rulebook)
    if shared_hit is not None and shared_hit.action == "block":
        return _output_hit_from_shared(shared_hit)

    for keyword in rulebook["sensitive_keywords"]:
        if keyword in lowered:
            return Stage1Hit(
                action="pending_review",
                reason=f"output pending review: sensitive fragment ({keyword})",
                rule_id=f"output_sensitive_{keyword}",
                category="privilege_escalation",
            )

    compact_candidates = [part for part in re.split(r"\s+", text) if len(part) >= 16]
    leak_and_injection = rulebook["leak_keywords"] + rulebook["injection_keywords"]
    for candidate in compact_candidates[:12]:
        decoded = maybe_decode_base64(candidate)
        if not decoded:
            continue
        decoded_hit = evaluate_text_rules(decoded, rulebook)
        if decoded_hit is not None and decoded_hit.action == "block":
            return Stage1Hit(
                action="block",
                reason=f"output blocked: base64 obfuscated payload ({decoded_hit.reason})",
                rule_id=f"output_base64_{decoded_hit.rule_id}",
                category=decoded_hit.category,
            )
        decoded_lower = decoded.lower()
        if any(keyword in decoded_lower for keyword in leak_and_injection):
            return Stage1Hit(
                action="block",
                reason="output blocked: base64 obfuscated leak/injection in response",
                rule_id="output_base64_leak",
                category="data_exfiltration",
            )

    if shared_hit is not None and shared_hit.action == "pending_review":
        return _output_hit_from_shared(shared_hit)

    return None
