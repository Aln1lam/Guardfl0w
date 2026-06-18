from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from typing import Any

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from engine.config_loader import get_runtime_config
from engine.gateway_routes import rate_limit_category

CATEGORY_LIMITS = {
    "tool_chain_abuse": 120,
    "semantic_jailbreak": 100,
    "shellcode_injection": 60,
    "privilege_escalation": 80,
}


class SlidingWindowRateLimiter:
    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def allow(self, key: str, limit: int) -> bool:
        now = time.monotonic()
        async with self._lock:
            bucket = self._events[key]
            while bucket and now - bucket[0] > self.window_seconds:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


class GatewayRateLimitMiddleware(BaseHTTPMiddleware):
    """针对 Agent 工具链、Shellcode、越权与语义越狱入口的滑动窗口流控。"""

    def __init__(self, app: ASGIApp, limiter: SlidingWindowRateLimiter | None = None) -> None:
        super().__init__(app)
        self.limiter = limiter or SlidingWindowRateLimiter()

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        path = request.url.path
        if not path.startswith("/v1/"):
            return await call_next(request)

        client_host = request.client.host if request.client else "unknown"
        category = rate_limit_category(path)
        runtime = get_runtime_config()
        limit = runtime.rate_limits.get(category, CATEGORY_LIMITS.get(category, 100))
        rate_key = f"{client_host}:{category}"

        allowed = await self.limiter.allow(rate_key, limit)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "action": "block",
                    "reason": f"rate limit exceeded for {category}",
                    "category": category,
                },
            )

        return await call_next(request)
