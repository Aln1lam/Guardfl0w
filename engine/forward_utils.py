"""Shared upstream forwarding helpers for proxy and flow resume."""

from __future__ import annotations

import os

from starlette.requests import Request

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_RESPONSE_STRIP_HEADERS = frozenset({"content-encoding", "transfer-encoding", "connection", "keep-alive"})


def resolve_upstream_base() -> str:
    return (os.getenv("GUARDFLOW_UPSTREAM_URL") or os.getenv("DIFY_BACKEND_URL") or "http://127.0.0.1:3000").rstrip("/")


def build_upstream_url(*, path: str, query_string: str = "") -> str:
    base = resolve_upstream_base()
    target = f"{base}{path}"
    if query_string:
        target = f"{target}?{query_string}"
    return target


def filter_forward_headers(request: Request) -> dict[str, str]:
    """Strip hop-by-hop headers while preserving Authorization and business headers."""
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        if key.lower() in _HOP_BY_HOP_HEADERS:
            continue
        headers[key] = value
    auth = request.headers.get("authorization")
    if auth and "authorization" not in {k.lower() for k in headers}:
        headers["Authorization"] = auth
    return headers


def filter_response_headers(headers: dict[str, str]) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key.lower() not in _RESPONSE_STRIP_HEADERS}
