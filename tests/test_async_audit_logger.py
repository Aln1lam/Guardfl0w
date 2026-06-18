from __future__ import annotations

import asyncio
import json
from pathlib import Path

from engine.async_audit import AsyncAuditLogger, reset_audit_logger


def _read_log_lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def test_high_concurrency_enqueue_is_non_blocking(tmp_path: Path) -> None:
    reset_audit_logger()
    audit_log_path = tmp_path / "audit.log"

    async def run() -> AsyncAuditLogger:
        logger = AsyncAuditLogger(path=audit_log_path, batch_size=50, flush_interval=1.0)
        await logger.start()

        async def push_one(index: int) -> None:
            logger.enqueue(f"source-{index}", "allow", f"concurrent log {index}")

        await asyncio.gather(*(push_one(i) for i in range(200)))

        assert logger.buffer_size > 0 or logger.flush_count > 0
        await logger.stop()
        return logger

    logger = asyncio.run(run())

    records = _read_log_lines(audit_log_path)
    assert len(records) == 200
    assert logger.buffer_size == 0
    assert logger.flush_count >= 1


def test_batch_flush_at_fifty_records(tmp_path: Path) -> None:
    reset_audit_logger()
    audit_log_path = tmp_path / "audit.log"

    async def run() -> AsyncAuditLogger:
        logger = AsyncAuditLogger(path=audit_log_path, batch_size=50, flush_interval=60.0)
        await logger.start()

        for index in range(50):
            logger.enqueue("batch-test", "block", f"batch item {index}")

        for _ in range(50):
            if logger.flush_count >= 1:
                break
            await asyncio.sleep(0.01)

        await logger.stop()
        return logger

    logger = asyncio.run(run())

    records = _read_log_lines(audit_log_path)
    assert len(records) == 50
    assert logger.flush_count >= 1
    assert all(record["action"] == "block" for record in records)


def test_timer_flush_after_interval(tmp_path: Path) -> None:
    reset_audit_logger()
    audit_log_path = tmp_path / "audit.log"

    async def run() -> AsyncAuditLogger:
        logger = AsyncAuditLogger(path=audit_log_path, batch_size=500, flush_interval=0.1)
        await logger.start()

        for index in range(10):
            logger.enqueue("timer-test", "allow", f"timer item {index}")

        await asyncio.sleep(0.25)
        await logger.stop()
        return logger

    logger = asyncio.run(run())

    records = _read_log_lines(audit_log_path)
    assert len(records) == 10
    assert logger.flush_count >= 1
