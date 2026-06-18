"""网关路由注册表：防御链与流控分类的统一来源。"""

from __future__ import annotations

DIFY_CORE_ROUTES: frozenset[str] = frozenset(
    {
        "/v1/chat-messages",
        "/v1/workflows/run",
        "/v1/completion-messages",
    }
)

TOOL_EXECUTE_PATH = "/v1/tools/execute"

ALL_DEFENDED_ROUTES: frozenset[str] = DIFY_CORE_ROUTES | frozenset({TOOL_EXECUTE_PATH})

DIFY_ROUTE_TOOL_NAMES: dict[str, str] = {
    "/v1/chat-messages": "dify_chat",
    "/v1/workflows/run": "dify_workflow",
    "/v1/completion-messages": "dify_completion",
    TOOL_EXECUTE_PATH: "tool_execute",
}

RATE_LIMIT_CATEGORY_BY_PATH: dict[str, str] = {
    TOOL_EXECUTE_PATH: "tool_chain_abuse",
    "/v1/workflows/run": "semantic_jailbreak",
    "/v1/chat-messages": "semantic_jailbreak",
    "/v1/completion-messages": "semantic_jailbreak",
}


def normalize_path(path: str) -> str:
    normalized = path if path.startswith("/") else f"/{path}"
    while "//" in normalized:
        normalized = normalized.replace("//", "/")
    return normalized


def is_defended_path(path: str) -> bool:
    return normalize_path(path) in ALL_DEFENDED_ROUTES


def is_dify_core_path(path: str) -> bool:
    return normalize_path(path) in DIFY_CORE_ROUTES


def rate_limit_category(path: str) -> str:
    return RATE_LIMIT_CATEGORY_BY_PATH.get(normalize_path(path), "privilege_escalation")


def dify_tool_name(path: str) -> str:
    return DIFY_ROUTE_TOOL_NAMES.get(normalize_path(path), "dify_request")
