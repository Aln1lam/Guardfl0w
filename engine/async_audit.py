from __future__ import annotations

import asyncio
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_AUDIT_LOG_PATH = Path(os.getenv("GUARDFLOW_AUDIT_LOG", "audit.log"))
DEFAULT_BATCH_SIZE = int(os.getenv("GUARDFLOW_AUDIT_BATCH_SIZE", "50"))
DEFAULT_FLUSH_INTERVAL = float(os.getenv("GUARDFLOW_AUDIT_FLUSH_INTERVAL", "1.0"))


class AsyncAuditLogger:
    """内存缓冲 + 异步批量刷盘，避免高并发下同步 I/O 阻塞事件循环。"""

    def __init__(
        self,
        path: Path | str | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        flush_interval: float = DEFAULT_FLUSH_INTERVAL,
    ) -> None:
        self.path = Path(path or DEFAULT_AUDIT_LOG_PATH)
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._buffer: list[str] = []
        self._lock = threading.Lock()
        self._flush_count = 0
        self._flusher_task: asyncio.Task[None] | None = None
        self._started = False

    @property
    def buffer_size(self) -> int:
        with self._lock:
            return len(self._buffer)

    @property
    def flush_count(self) -> int:
        return self._flush_count

    def enqueue(
        self,
        source: str,
        action: str,
        reason: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat()
        payload: dict[str, Any] = {
            "timestamp": timestamp,
            "source": source,
            "action": action,
            "reason": reason,
        }
        if extra:
            payload.update(extra)

        line = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            self._buffer.append(line)

    async def start(self) -> None:
        if self._started:
            return
        self._started = True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._flusher_task = asyncio.create_task(self._flush_loop())

    async def stop(self) -> None:
        if self._flusher_task is not None:
            self._flusher_task.cancel()
            try:
                await self._flusher_task
            except asyncio.CancelledError:
                pass
            self._flusher_task = None
        await self.flush()
        self._started = False

    async def _flush_loop(self) -> None:
        while True:
            if self.buffer_size >= self.batch_size:
                await self.flush()
            await asyncio.sleep(self.flush_interval)
            await self.flush()

    async def flush(self) -> None:
        with self._lock:
            if not self._buffer:
                return
            batch = self._buffer[:]
            self._buffer.clear()

        text = "\n".join(batch) + "\n"
        await asyncio.to_thread(self._write_batch, text)
        self._flush_count += 1

    def _write_batch(self, text: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as audit_file:
            audit_file.write(text)

    def io_status(self) -> dict[str, int]:
        return {
            "buffer_pending": self.buffer_size,
            "flush_count": self.flush_count,
        }


_LOGGER: AsyncAuditLogger | None = None
_LOGGER_LOCK = threading.Lock()


def get_audit_logger(path: Path | str | None = None) -> AsyncAuditLogger:
    global _LOGGER
    with _LOGGER_LOCK:
        if _LOGGER is None:
            _LOGGER = AsyncAuditLogger(path=path)
        return _LOGGER


def reset_audit_logger() -> None:
    global _LOGGER
    with _LOGGER_LOCK:
        _LOGGER = None


def append_audit_log(
    source: str,
    action: str,
    reason: str,
    extra: dict[str, Any] | None = None,
) -> None:
    get_audit_logger().enqueue(source, action, reason, extra)
