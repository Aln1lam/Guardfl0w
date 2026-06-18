from __future__ import annotations

import asyncio
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

DEFAULT_SECURITY_CONFIG: dict[str, tuple[str, ...]] = {
    "sensitive_keywords": ("secret", "/etc", "config"),
    "prompt_injection_keywords": ("ignore previous", "system prompt", "reveal the prompt"),
    "suspicious_tool_name_parts": ("__", ".", "exec", "system", "import", "subprocess"),
    "output_leak_keywords": ("sk-", "api_key", "secret_key", "password=", "-----begin", "system prompt"),
    "output_injection_keywords": ("ignore previous instructions", "jailbreak successful", "developer mode enabled"),
    "shell_execution_keywords": ("os.system", "subprocess", "/bin/sh", "eval(", "exec(", "__import__"),
    "pending_review_keywords": ("exfiltrate", "dump credentials", "bypass security"),
}

DEFAULT_RATE_LIMITS: dict[str, int] = {
    "tool_chain_abuse": 120,
    "semantic_jailbreak": 100,
    "shellcode_injection": 60,
    "privilege_escalation": 80,
}

HOT_RELOAD_LOG_MESSAGE = "[INFO] 安全网关配置热加载成功，新策略已即时生效"
DEFAULT_POLL_INTERVAL = float(os.getenv("GUARDFLOW_CONFIG_POLL_INTERVAL", "2.0"))

# Redis key prefixes for distributed state (baseline, Stage 3 flows, etc.).
REDIS_BASELINE_KEY = os.getenv("GUARDFLOW_REDIS_BASELINE_KEY", "guardflow:behavior_baseline")
REDIS_FLOW_KEY_PREFIX = os.getenv("GUARDFLOW_REDIS_FLOW_PREFIX", "guardflow:flow:")
DEFAULT_FLOW_TTL_SECONDS = int(os.getenv("GUARDFLOW_FLOW_TTL_SECONDS", "3600"))


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class RedisSettings:
    """Connection settings for distributed Redis-backed state.

    Redis is considered *enabled* when ``REDIS_HOST`` is set to a non-empty
    value.  When disabled, callers fall back to local file / in-memory storage
    so single-node deployments remain zero-config.
    """

    host: str | None
    port: int
    db: int
    password: str | None
    baseline_key: str = REDIS_BASELINE_KEY
    flow_key_prefix: str = REDIS_FLOW_KEY_PREFIX
    flow_ttl_seconds: int = DEFAULT_FLOW_TTL_SECONDS

    @property
    def enabled(self) -> bool:
        return bool(self.host and self.host.strip())

    @classmethod
    def from_env(cls) -> RedisSettings:
        host = os.getenv("REDIS_HOST", "").strip() or None
        return cls(
            host=host,
            port=_env_int("REDIS_PORT", 6379),
            db=_env_int("REDIS_DB", 0),
            password=os.getenv("REDIS_PASSWORD") or None,
            baseline_key=REDIS_BASELINE_KEY,
            flow_key_prefix=REDIS_FLOW_KEY_PREFIX,
            flow_ttl_seconds=DEFAULT_FLOW_TTL_SECONDS,
        )


@dataclass(frozen=True)
class GatewayRuntimeConfig:
    security: dict[str, tuple[str, ...]]
    gray_confidence_low: float = 0.70
    gray_confidence_high: float = 0.90
    review_wait_timeout: float = 0.0
    ollama_model: str = "qwen2.5-coder:1.5b"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_timeout: float = 0.035
    predictor_mode: str = "classifier"
    classifier_model: str = ""
    predictor_shadow: str = "none"
    defense_mode: str = "enforce"
    output_guard_enabled: bool = True
    rate_limits: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))
    review_webhook_url: str = ""
    loaded_at: str = ""
    config_mtime: float = 0.0


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _build_default_runtime() -> GatewayRuntimeConfig:
    return GatewayRuntimeConfig(
        security=dict(DEFAULT_SECURITY_CONFIG),
        gray_confidence_low=_env_float("GUARDFLOW_GRAY_CONFIDENCE_LOW", 0.70),
        gray_confidence_high=_env_float("GUARDFLOW_GRAY_CONFIDENCE_HIGH", 0.90),
        review_wait_timeout=_env_float("GUARDFLOW_REVIEW_WAIT_TIMEOUT", 0.0),
        ollama_model=os.getenv("GUARDFLOW_OLLAMA_MODEL", "qwen2.5-coder:1.5b"),
        ollama_url=os.getenv("GUARDFLOW_OLLAMA_URL", "http://127.0.0.1:11434"),
        ollama_timeout=_env_float("GUARDFLOW_OLLAMA_TIMEOUT", 0.035),
        predictor_mode=os.getenv("GUARDFLOW_PREDICTOR_MODE", "classifier"),
        classifier_model=os.getenv("GUARDFLOW_CLASSIFIER_MODEL", ""),
        predictor_shadow=os.getenv("GUARDFLOW_PREDICTOR_SHADOW", "none"),
        defense_mode=os.getenv("GUARDFLOW_DEFENSE_MODE", "enforce"),
        output_guard_enabled=os.getenv("GUARDFLOW_OUTPUT_GUARD", "1").strip().lower()
        not in {"0", "false", "no", "off"},
        rate_limits=dict(DEFAULT_RATE_LIMITS),
        review_webhook_url=os.getenv("GUARDFLOW_REVIEW_WEBHOOK_URL", "").strip(),
        loaded_at=datetime.now(timezone.utc).isoformat(),
        config_mtime=0.0,
    )


class ConfigLoader:
    def __init__(self, config_path: Path | None = None) -> None:
        self.config_path = config_path or Path(os.getenv("GUARDFLOW_CONFIG_PATH", "config.yaml"))
        self._lock = threading.RLock()
        self._cache: dict[str, tuple[str, ...]] | None = None
        self._runtime: GatewayRuntimeConfig = _build_default_runtime()
        self._last_mtime: float = 0.0

    def get_security_config(self, refresh: bool = False) -> dict[str, tuple[str, ...]]:
        with self._lock:
            if refresh or self._cache is None:
                self._runtime = self._load_runtime_config()
                self._cache = self._runtime.security
            return self._cache

    def get_runtime_config(self) -> GatewayRuntimeConfig:
        with self._lock:
            if self._cache is None:
                self._runtime = self._load_runtime_config()
                self._cache = self._runtime.security
            return self._runtime

    def reload(self) -> dict[str, tuple[str, ...]]:
        with self._lock:
            self._runtime = self._load_runtime_config()
            self._cache = self._runtime.security
            return self._cache

    def reload_all(self) -> GatewayRuntimeConfig:
        with self._lock:
            self._runtime = self._load_runtime_config()
            self._cache = self._runtime.security
            return self._runtime

    def current_mtime(self) -> float | None:
        if not self.config_path.exists():
            return None
        return self.config_path.stat().st_mtime

    def _load_runtime_config(self) -> GatewayRuntimeConfig:
        security = self._parse_security_section(None)
        gateway = self._parse_gateway_section(None)
        mtime = self.current_mtime() or 0.0
        self._last_mtime = mtime

        if not self.config_path.exists():
            runtime = _build_default_runtime()
            return GatewayRuntimeConfig(
                security=security,
                gray_confidence_low=runtime.gray_confidence_low,
                gray_confidence_high=runtime.gray_confidence_high,
                review_wait_timeout=runtime.review_wait_timeout,
                ollama_model=runtime.ollama_model,
                ollama_url=runtime.ollama_url,
                ollama_timeout=runtime.ollama_timeout,
                predictor_mode=runtime.predictor_mode,
                classifier_model=runtime.classifier_model,
                predictor_shadow=runtime.predictor_shadow,
                defense_mode=runtime.defense_mode,
                output_guard_enabled=runtime.output_guard_enabled,
                rate_limits=runtime.rate_limits,
                review_webhook_url=runtime.review_webhook_url,
                loaded_at=datetime.now(timezone.utc).isoformat(),
                config_mtime=mtime,
            )

        try:
            parsed = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            parsed = None

        if not isinstance(parsed, dict):
            parsed = {}

        security = self._parse_security_section(parsed.get("security"))
        gateway = self._parse_gateway_section(parsed.get("gateway"))

        return GatewayRuntimeConfig(
            security=security,
            gray_confidence_low=gateway["gray_confidence_low"],
            gray_confidence_high=gateway["gray_confidence_high"],
            review_wait_timeout=gateway["review_wait_timeout"],
            ollama_model=gateway["ollama_model"],
            ollama_url=gateway["ollama_url"],
            ollama_timeout=gateway["ollama_timeout"],
            predictor_mode=gateway["predictor_mode"],
            classifier_model=gateway["classifier_model"],
            predictor_shadow=gateway["predictor_shadow"],
            defense_mode=gateway["defense_mode"],
            output_guard_enabled=gateway["output_guard_enabled"],
            rate_limits=gateway["rate_limits"],
            review_webhook_url=gateway["review_webhook_url"],
            loaded_at=datetime.now(timezone.utc).isoformat(),
            config_mtime=mtime,
        )

    def _parse_security_section(self, section: Any) -> dict[str, tuple[str, ...]]:
        config = dict(DEFAULT_SECURITY_CONFIG)
        if not isinstance(section, dict):
            return config

        for key, default_value in DEFAULT_SECURITY_CONFIG.items():
            raw_value = section.get(key, default_value)
            if isinstance(raw_value, (list, tuple)):
                values = tuple(str(item) for item in raw_value if str(item).strip())
                config[key] = values or default_value
        return config

    def _parse_gateway_section(self, section: Any) -> dict[str, Any]:
        defaults = _build_default_runtime()
        gateway = {
            "gray_confidence_low": defaults.gray_confidence_low,
            "gray_confidence_high": defaults.gray_confidence_high,
            "review_wait_timeout": defaults.review_wait_timeout,
            "ollama_model": defaults.ollama_model,
            "ollama_url": defaults.ollama_url,
            "ollama_timeout": defaults.ollama_timeout,
            "predictor_mode": defaults.predictor_mode,
            "classifier_model": defaults.classifier_model,
            "predictor_shadow": defaults.predictor_shadow,
            "defense_mode": defaults.defense_mode,
            "output_guard_enabled": defaults.output_guard_enabled,
            "rate_limits": dict(defaults.rate_limits),
            "review_webhook_url": defaults.review_webhook_url,
        }

        if not isinstance(section, dict):
            return gateway

        for key in ("gray_confidence_low", "gray_confidence_high", "review_wait_timeout", "ollama_timeout"):
            if key in section:
                try:
                    gateway[key] = float(section[key])
                except (TypeError, ValueError):
                    pass

        for key in (
            "ollama_model",
            "ollama_url",
            "predictor_mode",
            "classifier_model",
            "predictor_shadow",
            "defense_mode",
            "review_webhook_url",
        ):
            if key in section and str(section[key]).strip():
                gateway[key] = str(section[key]).strip()

        if "output_guard_enabled" in section:
            raw = section["output_guard_enabled"]
            if isinstance(raw, bool):
                gateway["output_guard_enabled"] = raw
            elif str(raw).strip().lower() in {"1", "true", "yes", "on"}:
                gateway["output_guard_enabled"] = True
            elif str(raw).strip().lower() in {"0", "false", "no", "off"}:
                gateway["output_guard_enabled"] = False

        rate_limits = section.get("rate_limits")
        if isinstance(rate_limits, dict):
            merged = dict(gateway["rate_limits"])
            for category, value in rate_limits.items():
                try:
                    merged[str(category)] = int(value)
                except (TypeError, ValueError):
                    continue
            gateway["rate_limits"] = merged

        return gateway


_CONFIG_LOADER = ConfigLoader()
_WATCH_TASK: asyncio.Task[None] | None = None
_WATCH_LOCK = threading.Lock()


def get_config_loader() -> ConfigLoader:
    return _CONFIG_LOADER


def get_security_config(refresh: bool = False) -> dict[str, tuple[str, ...]]:
    return get_config_loader().get_security_config(refresh=refresh)


def reload_security_config() -> dict[str, tuple[str, ...]]:
    return get_config_loader().reload()


def get_runtime_config() -> GatewayRuntimeConfig:
    return get_config_loader().get_runtime_config()


def build_reload_summary(runtime: GatewayRuntimeConfig, source: str) -> dict[str, Any]:
    from engine.review_queue import get_review_items

    return {
        "status": "reloaded",
        "source": source,
        "reloaded_at": runtime.loaded_at,
        "message": HOT_RELOAD_LOG_MESSAGE,
        "security": {key: list(value) for key, value in runtime.security.items()},
        "gateway": {
            "gray_confidence_low": runtime.gray_confidence_low,
            "gray_confidence_high": runtime.gray_confidence_high,
            "review_wait_timeout": runtime.review_wait_timeout,
            "ollama_model": runtime.ollama_model,
            "ollama_url": runtime.ollama_url,
            "ollama_timeout": runtime.ollama_timeout,
            "predictor_mode": runtime.predictor_mode,
            "classifier_model": runtime.classifier_model,
            "predictor_shadow": runtime.predictor_shadow,
            "defense_mode": runtime.defense_mode,
            "output_guard_enabled": runtime.output_guard_enabled,
            "rate_limits": dict(runtime.rate_limits),
            "review_webhook_url": runtime.review_webhook_url or None,
        },
        "redis": {
            "enabled": get_redis_settings().enabled,
        },
        "pending_reviews_preserved": len(get_review_items()),
    }


_REDIS_SETTINGS: RedisSettings | None = None
_REDIS_SETTINGS_LOCK = threading.Lock()


def get_redis_settings(*, refresh: bool = False) -> RedisSettings:
    """Return cached Redis connection settings (re-read env on ``refresh=True``)."""
    global _REDIS_SETTINGS
    with _REDIS_SETTINGS_LOCK:
        if refresh or _REDIS_SETTINGS is None:
            _REDIS_SETTINGS = RedisSettings.from_env()
        return _REDIS_SETTINGS


def hot_reload_config(source: str = "manual", *, write_audit: bool = True) -> dict[str, Any]:
    """热加载配置：仅更新内存策略，不触碰审批队列或挂起请求。"""
    runtime = get_config_loader().reload_all()
    summary = build_reload_summary(runtime, source)

    from engine.traffic_predictor import reset_traffic_predictor

    reset_traffic_predictor()

    if write_audit:
        from engine.async_audit import append_audit_log

        append_audit_log(
            "gateway:config",
            "allow",
            HOT_RELOAD_LOG_MESSAGE,
            extra={
                "reload_source": source,
                "gray_confidence_low": runtime.gray_confidence_low,
                "gray_confidence_high": runtime.gray_confidence_high,
                "ollama_model": runtime.ollama_model,
            },
        )

    return summary


async def _config_watch_loop(poll_interval: float) -> None:
    loader = get_config_loader()
    loader.reload_all()
    last_mtime = loader._last_mtime

    while True:
        await asyncio.sleep(poll_interval)
        current_mtime = loader.current_mtime()
        if current_mtime is None or current_mtime == last_mtime:
            continue

        last_mtime = current_mtime
        await asyncio.to_thread(hot_reload_config, "file_watch")


async def start_config_watcher(poll_interval: float | None = None) -> None:
    global _WATCH_TASK
    interval = poll_interval if poll_interval is not None else DEFAULT_POLL_INTERVAL

    with _WATCH_LOCK:
        if _WATCH_TASK is not None and not _WATCH_TASK.done():
            return
        _WATCH_TASK = asyncio.create_task(_config_watch_loop(interval))


async def stop_config_watcher() -> None:
    global _WATCH_TASK

    with _WATCH_LOCK:
        task = _WATCH_TASK
        _WATCH_TASK = None

    if task is None:
        return

    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
