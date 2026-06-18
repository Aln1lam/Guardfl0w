from __future__ import annotations

import asyncio
import importlib
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

from engine.kv_store import LocalFileStore, RedisStore, get_kv_store, reset_kv_store


def _run(coro):
    return asyncio.run(coro)


def test_local_store_get_missing_key(tmp_path: Path) -> None:
    store = LocalFileStore(path=tmp_path / "kv_snapshot.json")
    assert _run(store.get("missing")) is None


def test_local_store_set_and_get(tmp_path: Path) -> None:
    store = LocalFileStore(path=tmp_path / "kv_snapshot.json")
    assert _run(store.set("alpha", "one")) is True
    assert _run(store.get("alpha")) == "one"


def test_local_store_sadd_and_smembers(tmp_path: Path) -> None:
    store = LocalFileStore(path=tmp_path / "kv_snapshot.json")
    assert _run(store.sadd("tool:sigs", "sig-a")) is True
    assert _run(store.sadd("tool:sigs", "sig-a")) is False
    assert _run(store.sadd("tool:sigs", "sig-b")) is True
    assert _run(store.smembers("tool:sigs")) == {"sig-a", "sig-b"}


def test_local_store_incr(tmp_path: Path) -> None:
    store = LocalFileStore(path=tmp_path / "kv_snapshot.json")
    assert _run(store.incr("tool:calls")) == 1
    assert _run(store.incr("tool:calls", 4)) == 5
    assert _run(store.get("tool:calls")) == "5"


def test_local_store_persists_to_disk(tmp_path: Path) -> None:
    path = tmp_path / "persisted.json"
    store = LocalFileStore(path=path)
    _run(store.sadd("set:key", "member-1"))
    _run(store.incr("counter:key"))
    _run(store.close())

    reloaded = LocalFileStore(path=path)
    assert _run(reloaded.smembers("set:key")) == {"member-1"}
    assert _run(reloaded.get("counter:key")) == "1"


def test_redis_store_delegates_to_async_client() -> None:
    mock_client = AsyncMock()
    mock_client.get.return_value = "cached"
    mock_client.set.return_value = True
    mock_client.sadd.return_value = 1
    mock_client.smembers.return_value = {"a", "b"}
    mock_client.incrby.return_value = 7

    store = RedisStore(
        settings=MagicMock(host="redis", port=6379, db=0, password=None, enabled=True),
    )
    store._client = mock_client

    assert _run(store.get("k")) == "cached"
    assert _run(store.set("k", "v", expire=60)) is True
    assert _run(store.sadd("set", "m")) is True
    assert _run(store.smembers("set")) == {"a", "b"}
    assert _run(store.incr("counter", 3)) == 7

    mock_client.set.assert_any_call("k", "v", ex=60)


def test_get_kv_store_uses_local_when_redis_disabled(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("REDIS_HOST", raising=False)
    reset_kv_store()

    import engine.config_loader as config_loader

    importlib.reload(config_loader)
    reset_kv_store()

    monkeypatch.setenv("GUARDFLOW_BEHAVIOR_BASELINE", str(tmp_path / "baseline.json"))
    store = get_kv_store(refresh=True)
    assert isinstance(store, LocalFileStore)


def test_get_kv_store_uses_redis_when_host_set(monkeypatch) -> None:
    monkeypatch.setenv("REDIS_HOST", "127.0.0.1")
    reset_kv_store()

    import engine.config_loader as config_loader

    importlib.reload(config_loader)
    reset_kv_store()

    store = get_kv_store(refresh=True)
    assert isinstance(store, RedisStore)

    monkeypatch.delenv("REDIS_HOST", raising=False)
    importlib.reload(config_loader)
    reset_kv_store()
