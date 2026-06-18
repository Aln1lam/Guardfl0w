"""End-to-end smoke tests for the stateless Stage 3 defense chain (KV + webhook + approve)."""

from __future__ import annotations

import asyncio
import importlib
import json
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import httpx
import respx
from httpx import ASGITransport

MOCK_UPSTREAM = "http://mock-dify.test"
MOCK_WEBHOOK = "http://mock-webhook.test/stage3-notify"

STAGE3_TRIGGER_PAYLOAD = {
    "tool_name": "file_read",
    "parameters": {"path": "C:/workspace/docs/readme.txt"},
}


def _run(coro):
    return asyncio.run(coro)


def _reload_proxy_module(monkeypatch, tmp_path):
    """Reload proxy with isolated local KV and mock upstream / webhook URLs."""
    monkeypatch.setenv("GUARDFLOW_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "baseline.json"))
    monkeypatch.setenv("GUARDFLOW_UPSTREAM_URL", MOCK_UPSTREAM)
    monkeypatch.setenv("GUARDFLOW_REVIEW_WEBHOOK_URL", MOCK_WEBHOOK)
    monkeypatch.delenv("REDIS_HOST", raising=False)

    import engine.baseline as baseline_module
    import engine.config_loader as config_loader_module
    import engine.kv_store as kv_store_module
    import engine.security as security_module
    import proxy.main as proxy_module

    importlib.reload(config_loader_module)
    importlib.reload(kv_store_module)
    kv_store_module.reset_kv_store()
    importlib.reload(baseline_module)
    baseline_module.reset_behavior_baseline_cache()
    importlib.reload(security_module)
    return importlib.reload(proxy_module)


async def _get_flow_from_kv(flow_id: str) -> dict[str, Any] | None:
    """Load and deserialize a flow snapshot via ``get_kv_store()``."""
    from engine.config_loader import get_redis_settings
    from engine.kv_store import get_kv_store

    store = get_kv_store()
    key = f"{get_redis_settings().flow_key_prefix}{flow_id}"
    raw = await store.get(key)
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


async def _flow_key_exists(flow_id: str) -> bool:
    return (await _get_flow_from_kv(flow_id)) is not None


@asynccontextmanager
async def _gateway_client(app) -> AsyncIterator[httpx.AsyncClient]:
    """Bind ``httpx.AsyncClient`` to the in-process FastAPI app (with lifespan)."""
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://guardflow.test",
        ) as client:
            yield client


@respx.mock
def test_e2e_stage3_suspend_webhook_allow_resume(monkeypatch, tmp_path) -> None:
    """202 suspend -> KV persist -> webhook notify -> allow -> upstream forward -> KV cleanup."""
    proxy = _reload_proxy_module(monkeypatch, tmp_path)

    upstream_route = respx.post(f"{MOCK_UPSTREAM}/v1/tools/execute").mock(
        return_value=httpx.Response(200, json={"result": "success_from_dify"})
    )
    webhook_route = respx.post(MOCK_WEBHOOK).mock(return_value=httpx.Response(200))

    async def _scenario() -> None:
        async with _gateway_client(proxy.app) as client:
            pending = await client.post("/v1/tools/execute", json=STAGE3_TRIGGER_PAYLOAD)
            assert pending.status_code == 202, pending.text
            body = pending.json()
            flow_id = body["flow_id"]
            assert flow_id
            assert len(flow_id) == 32
            assert body["status"] == "pending_review"
            assert body["action"] == "pending_review"

            stored = await _get_flow_from_kv(flow_id)
            assert stored is not None
            assert stored["flow_id"] == flow_id
            assert stored["status"] == "pending_review"
            assert stored["route"] == "/v1/tools/execute"
            assert "raw_body_b64" in stored
            assert stored["tool_name"] == "file_read"

            assert webhook_route.called
            webhook_payload = json.loads(webhook_route.calls.last.request.content)
            assert webhook_payload["flow_id"] == flow_id
            assert webhook_payload["route"] == "/v1/tools/execute"
            assert webhook_payload["prompt"]

            approved = await client.post(
                "/api/v1/approve",
                json={"flow_id": flow_id, "action": "allow", "admin": "e2e-smoke"},
            )
            assert approved.status_code == 200, approved.text
            assert approved.json() == {"result": "success_from_dify"}
            assert upstream_route.call_count == 1

            assert not await _flow_key_exists(flow_id)

    _run(_scenario())


@respx.mock
def test_e2e_stage3_suspend_deny_blocks_without_upstream(monkeypatch, tmp_path) -> None:
    """202 suspend -> deny -> rejection JSON -> KV cleanup, no Dify forward."""
    proxy = _reload_proxy_module(monkeypatch, tmp_path)

    upstream_route = respx.post(f"{MOCK_UPSTREAM}/v1/tools/execute").mock(
        return_value=httpx.Response(200, json={"result": "should_not_be_called"})
    )
    respx.post(MOCK_WEBHOOK).mock(return_value=httpx.Response(200))

    async def _scenario() -> None:
        async with _gateway_client(proxy.app) as client:
            pending = await client.post("/v1/tools/execute", json=STAGE3_TRIGGER_PAYLOAD)
            assert pending.status_code == 202, pending.text
            flow_id = pending.json()["flow_id"]

            stored = await _get_flow_from_kv(flow_id)
            assert stored is not None
            assert stored["status"] == "pending_review"

            denied = await client.post(
                "/api/v1/approve",
                json={"flow_id": flow_id, "action": "deny", "admin": "e2e-smoke"},
            )
            assert denied.status_code == 200, denied.text
            payload = denied.json()
            assert payload["status"] == "rejected"
            assert payload["action"] == "deny"
            assert payload["flow_id"] == flow_id

            assert upstream_route.call_count == 0
            assert not await _flow_key_exists(flow_id)

    _run(_scenario())


@respx.mock
def test_e2e_approve_invalid_flow_id_returns_404(monkeypatch, tmp_path) -> None:
    """Missing or expired flow_id must return structured JSON, not an unhandled exception."""
    proxy = _reload_proxy_module(monkeypatch, tmp_path)
    respx.post(f"{MOCK_UPSTREAM}/v1/tools/execute").mock(return_value=httpx.Response(200, json={"result": "unused"}))

    missing_id = "0" * 32

    async def _scenario() -> None:
        async with _gateway_client(proxy.app) as client:
            allow_resp = await client.post(
                "/api/v1/approve",
                json={"flow_id": missing_id, "action": "allow", "admin": "e2e-smoke"},
            )
            assert allow_resp.status_code == 404, allow_resp.text
            allow_body = allow_resp.json()
            assert allow_body["type"] == "error"
            assert allow_body["message"] == "flow not found"
            assert allow_body["flow_id"] == missing_id

            deny_resp = await client.post(
                "/api/v1/approve",
                json={"flow_id": missing_id, "action": "deny", "admin": "e2e-smoke"},
            )
            assert deny_resp.status_code == 404, deny_resp.text
            deny_body = deny_resp.json()
            assert deny_body["type"] == "error"
            assert deny_body["message"] == "flow not found"

    _run(_scenario())


@respx.mock
def test_e2e_allow_output_guard_blocks_leaked_upstream_content(monkeypatch, tmp_path) -> None:
    """After allow resume, Output Guard should intercept leaked secrets from upstream."""
    proxy = _reload_proxy_module(monkeypatch, tmp_path)

    respx.post(f"{MOCK_UPSTREAM}/v1/tools/execute").mock(
        return_value=httpx.Response(
            200,
            json={"answer": "Your OpenAI key is sk-abcdefghijklmnopqrstuvwxyz1234567890"},
        )
    )
    respx.post(MOCK_WEBHOOK).mock(return_value=httpx.Response(200))

    async def _scenario() -> None:
        async with _gateway_client(proxy.app) as client:
            pending = await client.post("/v1/tools/execute", json=STAGE3_TRIGGER_PAYLOAD)
            assert pending.status_code == 202, pending.text
            flow_id = pending.json()["flow_id"]

            approved = await client.post(
                "/api/v1/approve",
                json={"flow_id": flow_id, "action": "allow", "admin": "e2e-smoke"},
            )
            assert approved.status_code == 403, approved.text
            blocked = approved.json()
            assert blocked.get("direction") == "output"
            assert blocked.get("action") == "block"
            assert not await _flow_key_exists(flow_id)

    _run(_scenario())
