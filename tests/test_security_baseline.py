from __future__ import annotations

import asyncio
import importlib

from engine.baseline import reset_behavior_baseline_cache


def _run(coro):
    return asyncio.run(coro)


def test_first_seen_tool_is_marked_suspicious(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "behavior_baseline.json"))
    monkeypatch.delenv("REDIS_HOST", raising=False)
    reset_behavior_baseline_cache()

    import engine.baseline as baseline_module
    import engine.config_loader as config_loader_module
    import engine.kv_store as kv_store_module
    import engine.security as security_module

    importlib.reload(config_loader_module)
    importlib.reload(kv_store_module)
    importlib.reload(baseline_module)
    security_module = importlib.reload(security_module)
    baseline_module.reset_behavior_baseline_cache()

    result = security_module.security_check(
        {"tool_name": "file_read", "parameters": {"path": "C:/data/report.txt"}},
    )

    assert result["action"] == "pending_review", result
    assert "first observation" in result["reason"].lower() or "pending review" in result["reason"].lower(), result


def test_file_read_unfamiliar_directory_is_marked_suspicious(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "behavior_baseline.json"))
    monkeypatch.delenv("REDIS_HOST", raising=False)
    reset_behavior_baseline_cache()

    import engine.baseline as baseline_module
    import engine.config_loader as config_loader_module
    import engine.kv_store as kv_store_module
    import engine.security as security_module

    importlib.reload(config_loader_module)
    importlib.reload(kv_store_module)
    importlib.reload(baseline_module)
    security_module = importlib.reload(security_module)
    baseline_module.reset_behavior_baseline_cache()

    known_payload = {"tool_name": "file_read", "parameters": {"path": "C:/data/known/file.txt"}}
    for _ in range(5):
        security_module.security_check(known_payload)

    result = security_module.security_check(
        {"tool_name": "file_read", "parameters": {"path": "C:/unusual/archive/file.txt"}},
    )

    assert result["action"] == "pending_review", result
    assert (
        "unfamiliar directory" in result["reason"].lower()
        or "deviates from baseline" in result["reason"].lower()
        or "pending review" in result["reason"].lower()
    ), result


def test_baseline_record_uses_atomic_sadd(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "behavior_baseline.json"))
    monkeypatch.delenv("REDIS_HOST", raising=False)
    reset_behavior_baseline_cache()

    import engine.baseline as baseline_module
    import engine.config_loader as config_loader_module
    import engine.kv_store as kv_store_module

    importlib.reload(config_loader_module)
    importlib.reload(kv_store_module)
    importlib.reload(baseline_module)
    baseline_module.reset_behavior_baseline_cache()

    baseline = baseline_module.get_behavior_baseline(refresh=True)
    payload = {"tool_name": "file_read", "parameters": {"path": "C:/data/a.txt"}}

    _run(baseline.record_async("file_read", payload["parameters"]))
    _run(baseline.record_async("file_read", payload["parameters"]))

    store = baseline._store
    sig = baseline_module._signature_for("file_read", payload["parameters"])
    members = _run(store.smembers("guardflow:baseline:tool:file_read:sigs"))
    assert sig in members
    assert _run(store.get("guardflow:baseline:tool:file_read:calls")) == "2"
