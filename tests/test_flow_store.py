from __future__ import annotations

import asyncio
import importlib
from pathlib import Path

import pytest

from engine.flow_store import _flow_key, load_flow, new_flow_id, save_flow


def _run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize("payload", [{"flow_id": "abc123", "status": "pending_review", "prompt": "hello"}])
def test_save_and_load_flow(tmp_path: Path, monkeypatch, payload: dict) -> None:
    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "kv.json"))
    monkeypatch.delenv("REDIS_HOST", raising=False)

    import engine.config_loader as config_loader
    import engine.kv_store as kv_store

    importlib.reload(config_loader)
    kv_store.reset_kv_store()

    _run(save_flow(payload))
    loaded = _run(load_flow("abc123"))
    assert loaded is not None
    assert loaded["flow_id"] == "abc123"
    assert loaded["prompt"] == "hello"


def test_new_flow_id_is_hex() -> None:
    flow_id = new_flow_id()
    assert len(flow_id) == 32
    int(flow_id, 16)


def test_flow_key_uses_configured_prefix(monkeypatch) -> None:
    monkeypatch.setenv("GUARDFLOW_REDIS_FLOW_PREFIX", "custom:flow:")
    import engine.config_loader as config_loader

    importlib.reload(config_loader)
    config_loader.get_redis_settings(refresh=True)
    assert _flow_key("xyz") == "custom:flow:xyz"
