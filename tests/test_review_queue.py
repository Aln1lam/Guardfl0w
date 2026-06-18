from __future__ import annotations

import asyncio
import importlib
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from starlette.responses import Response


def _run(coro):
    return asyncio.run(coro)


def _reload_proxy_module(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARDFLOW_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "baseline.json"))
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


def _load_flow_from_kv(flow_id: str):
    from engine.flow_store import load_flow

    return _run(load_flow(flow_id))


def test_pending_review_persists_flow_and_returns_flow_id(monkeypatch, tmp_path) -> None:
    proxy_module = _reload_proxy_module(monkeypatch, tmp_path)
    webhook_mock = AsyncMock()

    with patch("engine.review_queue.notify_review_webhook", webhook_mock):
        with TestClient(proxy_module.app) as client:
            response = client.post(
                "/v1/tools/execute",
                json={"tool_name": "file_read", "parameters": {"path": "C:/workspace/docs/readme.txt"}},
            )

    assert response.status_code == 202, response.text
    body = response.json()
    assert body["status"] == "pending_review", body
    assert body["action"] == "pending_review", body
    flow_id = body["flow_id"]
    assert flow_id == body["review_id"]

    stored = _load_flow_from_kv(flow_id)
    assert stored is not None
    assert stored["flow_id"] == flow_id
    assert stored["status"] == "pending_review"
    assert stored["tool_name"] == "file_read"
    assert "raw_body_b64" in stored

    webhook_mock.assert_awaited()


def test_deny_flow_via_approve_api(monkeypatch, tmp_path) -> None:
    proxy_module = _reload_proxy_module(monkeypatch, tmp_path)

    with TestClient(proxy_module.app) as client:
        pending = client.post(
            "/v1/tools/execute",
            json={"tool_name": "file_read", "parameters": {"path": "C:/workspace/docs/readme.txt"}},
        )
        flow_id = pending.json()["flow_id"]

        denied = client.post(
            "/api/v1/approve",
            json={"flow_id": flow_id, "action": "deny", "admin": "tester"},
        )
        assert denied.status_code == 200, denied.text
        payload = denied.json()
        assert payload["status"] == "rejected"
        assert payload["action"] == "deny"

        missing = _load_flow_from_kv(flow_id)
        assert missing is None or missing.get("status") == "rejected"


def test_allow_flow_resumes_upstream_forward(monkeypatch, tmp_path) -> None:
    proxy_module = _reload_proxy_module(monkeypatch, tmp_path)

    async def _fake_allow(flow_id, request, *, admin="admin", predict_gray_traffic=None):
        from engine.flow_store import delete_flow
        from engine.review_queue import mark_flow_approved_metadata

        item = await mark_flow_approved_metadata(flow_id, admin=admin)
        await delete_flow(flow_id)
        upstream = Response(content=b'{"ok":true}', media_type="application/json", status_code=200)
        return upstream, {"status": "approved", "flow_id": flow_id, "item": item}

    with patch("proxy.main.allow_pending_flow", side_effect=_fake_allow):
        with TestClient(proxy_module.app) as client:
            pending = client.post(
                "/v1/tools/execute",
                json={"tool_name": "file_read", "parameters": {"path": "C:/workspace/docs/readme.txt"}},
            )
            flow_id = pending.json()["flow_id"]

            approved = client.post(
                "/api/v1/approve",
                json={"flow_id": flow_id, "action": "allow", "admin": "tester"},
            )

    assert approved.status_code == 200, approved.text
    assert approved.json()["ok"] is True

    audit_log = Path(tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "approved" in audit_log
    assert flow_id in audit_log
