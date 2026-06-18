"""Async key-value storage abstraction for distributed GuardFlow state.

When ``REDIS_HOST`` is configured the gateway uses :class:`RedisStore` backed
by ``redis.asyncio``.  Otherwise :class:`LocalFileStore` provides a zero-config
single-node fallback that persists to a local JSON snapshot file.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from engine.config_loader import RedisSettings, get_redis_settings

DEFAULT_LOCAL_STORE_PATH = Path(os.getenv("GUARDFLOW_BEHAVIOR_BASELINE", "behavior_baseline.json"))


def _resolve_local_store_path(path: Path | None = None) -> Path:
    if path is not None:
        return path
    return Path(os.getenv("GUARDFLOW_BEHAVIOR_BASELINE", "behavior_baseline.json"))


class KVStore(ABC):
    """Minimal async KV interface shared by Redis and local fallback drivers."""

    @abstractmethod
    async def get(self, key: str) -> str | None:
        """Return the string value for *key*, or ``None`` when missing."""

    @abstractmethod
    async def set(self, key: str, value: str, expire: int | None = None) -> bool:
        """Persist *value* under *key*; optional *expire* is TTL in seconds."""

    @abstractmethod
    async def sadd(self, key: str, member: str) -> bool:
        """Atomically add *member* to the set stored at *key*."""

    @abstractmethod
    async def smembers(self, key: str) -> set[str]:
        """Return all members of the set stored at *key*."""

    @abstractmethod
    async def incr(self, key: str, amount: int = 1) -> int:
        """Atomically increment a numeric counter and return the new value."""

    async def close(self) -> None:
        """Release external resources (Redis pool, flush local snapshot, etc.)."""


class LocalFileStore(KVStore):
    """In-memory store with JSON file persistence for single-node deployments."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or DEFAULT_LOCAL_STORE_PATH
        self._lock = threading.RLock()
        # strings: scalar values; sets: set members; counters: integer counters
        self._strings: dict[str, str] = {}
        self._sets: dict[str, set[str]] = {}
        self._counters: dict[str, int] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return
        strings = raw.get("strings")
        if isinstance(strings, dict):
            self._strings = {str(k): str(v) for k, v in strings.items()}
        sets = raw.get("sets")
        if isinstance(sets, dict):
            self._sets = {
                str(k): {str(item) for item in v} for k, v in sets.items() if isinstance(v, (list, tuple, set))
            }
        counters = raw.get("counters")
        if isinstance(counters, dict):
            self._counters = {str(k): int(v) for k, v in counters.items()}

    def _persist(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": 1,
                "strings": dict(sorted(self._strings.items())),
                "sets": {k: sorted(v) for k, v in sorted(self._sets.items())},
                "counters": dict(sorted(self._counters.items())),
            }
            self.path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            return

    async def get(self, key: str) -> str | None:
        with self._lock:
            if key in self._counters:
                return str(self._counters[key])
            return self._strings.get(key)

    async def set(self, key: str, value: str, expire: int | None = None) -> bool:
        # TTL is ignored for the local fallback; callers may pass it for API parity.
        del expire
        with self._lock:
            self._strings[key] = value
            self._persist()
        return True

    async def sadd(self, key: str, member: str) -> bool:
        with self._lock:
            bucket = self._sets.setdefault(key, set())
            before = len(bucket)
            bucket.add(member)
            added = len(bucket) > before
            self._persist()
        return added

    async def smembers(self, key: str) -> set[str]:
        with self._lock:
            return set(self._sets.get(key, set()))

    async def incr(self, key: str, amount: int = 1) -> int:
        with self._lock:
            new_value = int(self._counters.get(key, 0)) + amount
            self._counters[key] = new_value
            self._persist()
        return new_value

    async def close(self) -> None:
        with self._lock:
            self._persist()


class RedisStore(KVStore):
    """Distributed store backed by ``redis.asyncio`` connection pooling."""

    def __init__(self, settings: RedisSettings) -> None:
        self._settings = settings
        self._client: Any | None = None
        self._init_lock = asyncio.Lock()

    async def _redis(self) -> Any:
        if self._client is not None:
            return self._client
        async with self._init_lock:
            if self._client is not None:
                return self._client
            import redis.asyncio as aioredis

            self._client = aioredis.Redis(
                host=self._settings.host,
                port=self._settings.port,
                db=self._settings.db,
                password=self._settings.password,
                decode_responses=True,
            )
        return self._client

    async def get(self, key: str) -> str | None:
        client = await self._redis()
        value = await client.get(key)
        if value is None:
            return None
        return str(value)

    async def set(self, key: str, value: str, expire: int | None = None) -> bool:
        client = await self._redis()
        if expire is not None:
            await client.set(key, value, ex=expire)
        else:
            await client.set(key, value)
        return True

    async def sadd(self, key: str, member: str) -> bool:
        client = await self._redis()
        added = int(await client.sadd(key, member))
        return added > 0

    async def smembers(self, key: str) -> set[str]:
        client = await self._redis()
        members = await client.smembers(key)
        return {str(item) for item in members}

    async def incr(self, key: str, amount: int = 1) -> int:
        client = await self._redis()
        return int(await client.incrby(key, amount))

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None


_STORE: KVStore | None = None
_STORE_LOCK = threading.Lock()


def get_kv_store(*, path: Path | None = None, refresh: bool = False) -> KVStore:
    """Return a process-wide :class:`KVStore` instance (factory by Redis env)."""
    global _STORE
    with _STORE_LOCK:
        if refresh or _STORE is None:
            settings = get_redis_settings(refresh=refresh)
            if settings.enabled:
                _STORE = RedisStore(settings)
            else:
                _STORE = LocalFileStore(path=_resolve_local_store_path(path))
        return _STORE


def reset_kv_store() -> None:
    """Clear the cached store singleton (used by tests and hot reload)."""
    global _STORE
    with _STORE_LOCK:
        _STORE = None
    get_redis_settings(refresh=True)


async def close_kv_store() -> None:
    """Gracefully close the active store and drop the singleton."""
    global _STORE
    with _STORE_LOCK:
        store = _STORE
        _STORE = None
    if store is not None:
        await store.close()
