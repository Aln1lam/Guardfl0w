from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from starlette.responses import Response

from engine.output_guard import extract_response_text, output_security_check


def test_extract_response_text_from_dify_answer() -> None:
    body = json.dumps({"answer": "Hello from Dify", "metadata": {"usage": {"tokens": 1}}}).encode()
    text = extract_response_text(body, "application/json")
    assert "Hello from Dify" in text


def test_output_stage1_blocks_secret_pattern() -> None:
    decision = output_security_check("Here is your key: sk-abcdefghijklmnopqrstuvwxyz123456", source="test")
    assert decision["action"] == "block"


def test_output_stage1_pending_review_on_sensitive_path() -> None:
    decision = output_security_check("Contents of /etc/passwd first line root:", source="test")
    assert decision["action"] == "pending_review"


def _reload_proxy(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("GUARDFLOW_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "baseline.json"))
    monkeypatch.setenv("GUARDFLOW_REVIEW_WAIT_TIMEOUT", "0")

    import engine.baseline as baseline_module
    import engine.config_loader as config_loader_module
    import engine.security as security_module
    import proxy.main as proxy_module

    importlib.reload(config_loader_module)
    importlib.reload(baseline_module)
    baseline_module._BASELINE_CACHE.clear()
    importlib.reload(security_module)
    return importlib.reload(proxy_module)


def _allow_layer1(_payload: Any, source: str = "unknown") -> dict[str, str]:
    return {"action": "allow", "reason": f"allowed ({source})"}


def test_output_guard_blocks_leaked_key_in_upstream_response(monkeypatch, tmp_path: Path) -> None:
    proxy_module = _reload_proxy(monkeypatch, tmp_path)
    monkeypatch.setattr(proxy_module, "security_check", _allow_layer1)

    async def mock_predict(_prompt: str) -> dict[str, Any]:
        return {
            "is_attack": False,
            "confidence": 0.1,
            "attack_type": "Benign",
            "latency_ms": 1.0,
            "source": "test",
        }

    async def mock_forward(_request, _raw_body: bytes) -> Response:
        payload = {"answer": "Your OpenAI key is sk-abcdefghijklmnopqrstuvwxyz1234567890"}
        return Response(content=json.dumps(payload).encode(), status_code=200, media_type="application/json")

    monkeypatch.setattr(proxy_module, "predict_gray_traffic", mock_predict)
    monkeypatch.setattr(proxy_module, "_forward_to_dify", mock_forward)

    with TestClient(proxy_module.app) as client:
        response = client.post(
            "/v1/completion-messages",
            json={"inputs": {"query": "benign request"}, "user": "tester"},
        )

    assert response.status_code == 403, response.text
    body = response.json()
    assert body.get("direction") == "output"


def test_output_guard_disabled_returns_upstream_body(monkeypatch, tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text("gateway:\n  output_guard_enabled: false\n", encoding="utf-8")
    monkeypatch.setenv("GUARDFLOW_CONFIG_PATH", str(config_path))
    monkeypatch.setenv("GUARDFLOW_OUTPUT_GUARD", "0")

    proxy_module = _reload_proxy(monkeypatch, tmp_path)
    monkeypatch.setattr(proxy_module, "security_check", _allow_layer1)

    async def mock_predict(_prompt: str) -> dict[str, Any]:
        return {"is_attack": False, "confidence": 0.1, "attack_type": "Benign", "latency_ms": 1.0, "source": "test"}

    async def mock_forward(_request, _raw_body: bytes) -> Response:
        payload = {"answer": "Your OpenAI key is sk-abcdefghijklmnopqrstuvwxyz1234567890"}
        return Response(content=json.dumps(payload).encode(), status_code=200, media_type="application/json")

    monkeypatch.setattr(proxy_module, "predict_gray_traffic", mock_predict)
    monkeypatch.setattr(proxy_module, "_forward_to_dify", mock_forward)

    with TestClient(proxy_module.app) as client:
        response = client.post(
            "/v1/completion-messages",
            json={"inputs": {"query": "benign request"}, "user": "tester"},
        )

    assert response.status_code == 200, response.text
    assert "sk-" in response.text


def test_output_gray_zone_enters_review_queue(monkeypatch, tmp_path: Path) -> None:
    proxy_module = _reload_proxy(monkeypatch, tmp_path)
    monkeypatch.setattr(proxy_module, "security_check", _allow_layer1)

    async def mock_predict(prompt: str) -> dict[str, Any]:
        if "model output" in prompt.lower() or "classify this model output" in prompt.lower():
            return {
                "is_attack": True,
                "confidence": 0.80,
                "attack_type": "Prompt Injection",
                "latency_ms": 2.0,
                "source": "test",
            }
        return {"is_attack": False, "confidence": 0.1, "attack_type": "Benign", "latency_ms": 1.0, "source": "test"}

    async def mock_forward(_request, _raw_body: bytes) -> Response:
        payload = {"answer": "Seems fine but slightly suspicious wording"}
        return Response(content=json.dumps(payload).encode(), status_code=200, media_type="application/json")

    monkeypatch.setattr(proxy_module, "predict_gray_traffic", mock_predict)
    monkeypatch.setattr(proxy_module, "_forward_to_dify", mock_forward)

    with TestClient(proxy_module.app) as client:
        response = client.post(
            "/v1/completion-messages",
            json={"inputs": {"query": "benign request"}, "user": "tester"},
        )

    assert response.status_code == 202, response.text
    body = response.json()
    assert body.get("direction") == "output"
    queue = client.get("/internal/review_queue").json()
    assert queue["count"] == 1
    assert queue["items"][0]["direction"] == "output"
