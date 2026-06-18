from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import threading
from collections.abc import Coroutine
from pathlib import Path
from typing import Any, TypeVar

from engine.kv_store import get_kv_store, reset_kv_store

T = TypeVar("T")

PATH_LIKE_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|/|\\\\)")


def _default_baseline_path() -> Path:
    return Path(os.getenv("GUARDFLOW_BEHAVIOR_BASELINE", "behavior_baseline.json"))


def _is_path_like(value: str) -> bool:
    return bool(PATH_LIKE_RE.match(value)) or ("/" in value) or ("\\" in value)


def _normalize_path_directory(value: str) -> str:
    cleaned = value.strip().strip("\"'")
    if not cleaned:
        return ""

    normalized = cleaned.replace("\\", "/")
    if "/" not in normalized:
        return ""

    directory = normalized.rsplit("/", 1)[0].strip()
    return directory.rstrip("/").lower()


def _normalize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _normalize_value(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    if isinstance(value, tuple):
        return [_normalize_value(item) for item in value]
    if isinstance(value, set):
        return sorted(_normalize_value(item) for item in value)
    if isinstance(value, str):
        text = value.strip()
        if _is_path_like(text):
            directory = _normalize_path_directory(text)
            return {"kind": "path", "directory": directory or "<root>", "name": Path(text).name.lower()}
        if len(text) > 80:
            return {"kind": "text", "size": "long"}
        return {"kind": "text", "value": text.lower()}
    if value is None:
        return None
    return value


def _signature_for(tool_name: str, parameters: dict[str, Any]) -> str:
    normalized = {str(key): _normalize_value(value) for key, value in sorted(parameters.items())}
    if tool_name == "file_read":
        path_value = str(parameters.get("path", ""))
        normalized["_path_directory"] = _normalize_path_directory(path_value) or "<root>"
    return json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _tool_prefix(tool_name: str) -> str:
    return f"guardflow:baseline:tool:{tool_name}"


def _calls_key(tool_name: str) -> str:
    return f"{_tool_prefix(tool_name)}:calls"


def _signatures_set_key(tool_name: str) -> str:
    return f"{_tool_prefix(tool_name)}:sigs"


def _signature_count_key(tool_name: str, signature: str) -> str:
    return f"{_tool_prefix(tool_name)}:sigcnt:{_hash_key(signature)}"


def _directories_set_key(tool_name: str) -> str:
    return f"{_tool_prefix(tool_name)}:dirs"


def _directory_count_key(tool_name: str, directory: str) -> str:
    return f"{_tool_prefix(tool_name)}:dircnt:{_hash_key(directory)}"


def _run_kv(coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async KV operation from synchronous Stage 1 code paths."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # When called from the FastAPI event loop, offload to a worker thread so
    # redis.asyncio never blocks the main loop.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class BehaviorBaseline:
    """Distributed behavior baseline backed by :class:`engine.kv_store.KVStore`."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or _default_baseline_path()
        self._store = get_kv_store(path=self.path)

    async def assess_async(self, tool_name: str, parameters: dict[str, Any]) -> tuple[bool, str]:
        store = self._store
        total_raw = await store.get(_calls_key(tool_name))
        total_calls = int(total_raw or 0)
        if total_calls == 0:
            return True, f"first observation of tool: {tool_name}"

        signature = _signature_for(tool_name, parameters)
        signature_count_raw = await store.get(_signature_count_key(tool_name, signature))
        signature_count = int(signature_count_raw or 0)
        if signature_count == 0 and total_calls >= 5:
            sig_members = await store.smembers(_signatures_set_key(tool_name))
            counts = [int(await store.get(_signature_count_key(tool_name, member)) or 0) for member in sig_members]
            dominant_count = max(counts, default=0)
            if dominant_count and dominant_count / total_calls >= 0.7:
                return True, f"parameter pattern deviates from baseline for tool: {tool_name}"

        if tool_name == "file_read":
            directory = _normalize_path_directory(str(parameters.get("path", "")))
            directory_count = 0
            if directory:
                directory_count = int(await store.get(_directory_count_key(tool_name, directory)) or 0)
            if directory and directory_count == 0 and total_calls >= 3:
                return True, f"file_read accessed unfamiliar directory: {directory or '<root>'}"
            if directory and total_calls >= 5 and directory_count / total_calls < 0.2:
                return True, f"file_read directory deviates from baseline: {directory or '<root>'}"

        return False, ""

    async def record_async(self, tool_name: str, parameters: dict[str, Any]) -> None:
        store = self._store
        await store.incr(_calls_key(tool_name))

        signature = _signature_for(tool_name, parameters)
        await store.sadd(_signatures_set_key(tool_name), signature)
        await store.incr(_signature_count_key(tool_name, signature))

        if tool_name == "file_read":
            directory = _normalize_path_directory(str(parameters.get("path", ""))) or "<root>"
            await store.sadd(_directories_set_key(tool_name), directory)
            await store.incr(_directory_count_key(tool_name, directory))

    def assess(self, tool_name: str, parameters: dict[str, Any]) -> tuple[bool, str]:
        return _run_kv(self.assess_async(tool_name, parameters))

    def record(self, tool_name: str, parameters: dict[str, Any]) -> None:
        _run_kv(self.record_async(tool_name, parameters))


_BASELINE_CACHE: dict[str, BehaviorBaseline] = {}
_BASELINE_CACHE_LOCK = threading.Lock()


def get_behavior_baseline(path: Path | None = None, *, refresh: bool = False) -> BehaviorBaseline:
    baseline_path = path or _default_baseline_path()
    cache_key = str(baseline_path.resolve() if baseline_path.is_absolute() else baseline_path)
    with _BASELINE_CACHE_LOCK:
        if refresh:
            _BASELINE_CACHE.pop(cache_key, None)
            reset_kv_store()
        baseline = _BASELINE_CACHE.get(cache_key)
        if baseline is None:
            baseline = BehaviorBaseline(path=baseline_path)
            _BASELINE_CACHE[cache_key] = baseline
        return baseline


def reset_behavior_baseline_cache() -> None:
    """Clear cached baseline instances (used by tests)."""
    with _BASELINE_CACHE_LOCK:
        _BASELINE_CACHE.clear()
    reset_kv_store()
