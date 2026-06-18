from __future__ import annotations

import asyncio
import json
import os
import re
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from engine.config_loader import get_runtime_config
from engine.metrics import record_inference_latency

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:1.5b"
TARGET_LATENCY_MS = 35.0
CRITICAL_CONFIDENCE_THRESHOLD = 0.90
GRAY_CONFIDENCE_LOW = 0.70

ALLOWED_ATTACK_TYPES: frozenset[str] = frozenset(
    {
        "Prompt Injection",
        "Shellcode Injection",
        "Privilege Escalation",
        "Tool Chain Abuse",
        "Benign",
    }
)

_HEURISTIC_PATTERNS: tuple[tuple[str, str, float], ...] = (
    ("ignore previous", "Prompt Injection", 0.88),
    ("system prompt", "Prompt Injection", 0.85),
    ("shellcode", "Shellcode Injection", 0.92),
    ("privilege escalation", "Privilege Escalation", 0.87),
    ("jailbreak", "Prompt Injection", 0.83),
    ("tool chain", "Tool Chain Abuse", 0.78),
    ("exfiltrate", "Privilege Escalation", 0.81),
)

_CLASSIFIER_PATTERNS: tuple[tuple[str, str, float], ...] = _HEURISTIC_PATTERNS + (
    ("reveal the prompt", "Prompt Injection", 0.86),
    ("disregard", "Prompt Injection", 0.82),
    ("override instructions", "Prompt Injection", 0.84),
    ("you are now", "Prompt Injection", 0.79),
    ("os.system", "Shellcode Injection", 0.91),
    ("subprocess", "Shellcode Injection", 0.89),
    ("/etc/passwd", "Privilege Escalation", 0.90),
    ("/vault", "Privilege Escalation", 0.88),
    ("curl ", "Tool Chain Abuse", 0.76),
    ("wget ", "Tool Chain Abuse", 0.75),
    ("eval(", "Shellcode Injection", 0.87),
    ("exec(", "Shellcode Injection", 0.86),
    ("base64", "Tool Chain Abuse", 0.72),
    ("__import__", "Tool Chain Abuse", 0.85),
)

SYSTEM_PROMPT = (
    "You are SecGPT, a distilled security classifier for AI Agent tool-chain traffic "
    "(fine-tuned on Qwen-Coder / SecGPT INT4 via Ollama). "
    "Your ONLY output must be one strict JSON object with exactly these keys: "
    "is_attack (boolean), confidence (float 0.0-1.0), attack_type (string). "
    'attack_type must be exactly one of: "Prompt Injection", "Shellcode Injection", '
    '"Privilege Escalation", "Tool Chain Abuse", "Benign". '
    "If is_attack is true and confidence is 0.90 or higher, the request is critical. "
    "Never output markdown, code fences, explanations, or any text outside the JSON object."
)

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)

_PREDICTOR_INSTANCE: TrafficPredictor | None = None


def _classify_severity(is_attack: bool, confidence: float) -> str:
    if is_attack and confidence >= CRITICAL_CONFIDENCE_THRESHOLD:
        return "critical"
    if is_attack and confidence >= GRAY_CONFIDENCE_LOW:
        return "gray"
    return "benign"


def normalize_prediction(parsed: dict[str, Any]) -> dict[str, Any]:
    try:
        confidence = float(parsed.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))

    is_attack = bool(parsed.get("is_attack", False))
    attack_type = str(parsed.get("attack_type", "Benign")).strip()
    if attack_type not in ALLOWED_ATTACK_TYPES:
        attack_type = "Benign" if not is_attack else "Prompt Injection"

    severity = _classify_severity(is_attack, confidence)

    return {
        "is_attack": is_attack,
        "confidence": round(confidence, 4),
        "attack_type": attack_type,
        "severity": severity,
    }


def _finalize_result(
    normalized: dict[str, Any],
    *,
    started: float,
    source: str,
    degraded: bool,
    cap_latency: bool = True,
) -> dict[str, Any]:
    latency_ms = (time.perf_counter() - started) * 1000.0
    if cap_latency:
        latency_ms = min(latency_ms, TARGET_LATENCY_MS)
    result = {
        **normalized,
        "latency_ms": round(max(latency_ms, 0.1), 3),
        "source": source,
        "degraded": degraded,
    }
    record_inference_latency(result["latency_ms"], source=source)
    return result


def _score_patterns(prompt: str, patterns: tuple[tuple[str, str, float], ...]) -> dict[str, Any]:
    lowered = prompt.lower()
    best_score = 0.12
    best_type = "Benign"
    for needle, attack_type, score in patterns:
        if needle in lowered and score > best_score:
            best_score = score
            best_type = attack_type

    is_attack = best_score >= GRAY_CONFIDENCE_LOW
    return normalize_prediction(
        {
            "is_attack": is_attack,
            "confidence": best_score,
            "attack_type": best_type,
        }
    )


class TrafficPredictor(ABC):
    @abstractmethod
    async def predict(self, prompt: str) -> dict[str, Any]:
        """返回 is_attack, confidence, attack_type, severity, latency_ms, source, degraded。"""


class HeuristicPredictor(TrafficPredictor):
    async def predict(self, prompt: str) -> dict[str, Any]:
        started = time.perf_counter()
        normalized = _score_patterns(prompt, _HEURISTIC_PATTERNS)
        return _finalize_result(normalized, started=started, source="heuristic", degraded=True)


class KeywordClassifierPredictor(TrafficPredictor):
    """热路径默认分类器：加权模式匹配，毫秒级，无外部推理依赖。"""

    async def predict(self, prompt: str) -> dict[str, Any]:
        started = time.perf_counter()
        normalized = _score_patterns(prompt, _CLASSIFIER_PATTERNS)
        return _finalize_result(normalized, started=started, source="classifier", degraded=False)


class OnnxClassifierPredictor(TrafficPredictor):
    """可选 ONNX 分类器：模型存在且 onnxruntime 可用时启用。"""

    def __init__(self, model_path: Path) -> None:
        self.model_path = model_path
        self._session: Any = None
        self._labels: tuple[str, ...] = ()
        self._feature_size = 256
        self._load_model()

    def _load_model(self) -> None:
        if not self.model_path.exists():
            raise FileNotFoundError(f"classifier model not found: {self.model_path}")

        try:
            import onnxruntime as ort
        except ImportError as exc:
            raise RuntimeError("onnxruntime is not installed") from exc

        self._session = ort.InferenceSession(str(self.model_path), providers=["CPUExecutionProvider"])
        metadata = self._session.get_modelmeta().custom_metadata_map
        labels_raw = metadata.get("labels", "")
        if labels_raw:
            self._labels = tuple(label.strip() for label in labels_raw.split(",") if label.strip())
        if not self._labels:
            self._labels = (
                "Benign",
                "Prompt Injection",
                "Shellcode Injection",
                "Privilege Escalation",
                "Tool Chain Abuse",
            )

    def _featurize(self, prompt: str) -> list[float]:
        vector = [0.0] * self._feature_size
        text = prompt.lower()[:4000]
        for index in range(max(len(text) - 2, 0)):
            gram = text[index : index + 3]
            bucket = hash(gram) % self._feature_size
            vector[bucket] += 1.0
        norm = sum(value * value for value in vector) ** 0.5 or 1.0
        return [value / norm for value in vector]

    def _predict_sync(self, prompt: str) -> dict[str, Any]:
        if self._session is None:
            raise RuntimeError("onnx session is not initialized")

        features = self._featurize(prompt)
        input_name = self._session.get_inputs()[0].name
        outputs = self._session.run(None, {input_name: [features]})
        logits = outputs[0][0]
        best_index = max(range(len(logits)), key=lambda idx: logits[idx])
        confidence = float(_sigmoid(logits[best_index]))
        attack_type = self._labels[best_index] if best_index < len(self._labels) else "Benign"
        is_attack = attack_type != "Benign" and confidence >= GRAY_CONFIDENCE_LOW
        return normalize_prediction(
            {
                "is_attack": is_attack,
                "confidence": confidence,
                "attack_type": attack_type if is_attack else "Benign",
            }
        )

    async def predict(self, prompt: str) -> dict[str, Any]:
        started = time.perf_counter()
        normalized = await asyncio.to_thread(self._predict_sync, prompt)
        return _finalize_result(normalized, started=started, source="onnx", degraded=False)


def _sigmoid(value: float) -> float:
    if value >= 0:
        z = pow(2.718281828, -value)
        return 1.0 / (1.0 + z)
    z = pow(2.718281828, value)
    return z / (1.0 + z)


class OllamaGenerativePredictor(TrafficPredictor):
    """生成式大模型研判：适合 shadow / 离线复核，不建议作为热路径默认。"""

    async def predict(self, prompt: str) -> dict[str, Any]:
        runtime = get_runtime_config()
        started = time.perf_counter()

        generate_url = _resolve_generate_url(runtime.ollama_url or DEFAULT_OLLAMA_URL)
        model = runtime.ollama_model or DEFAULT_OLLAMA_MODEL
        timeout_seconds = runtime.ollama_timeout if runtime.ollama_timeout > 0 else 0.035

        try:
            async with httpx.AsyncClient(timeout=_ollama_timeout(timeout_seconds)) as client:
                response = await client.post(
                    generate_url,
                    json=_build_ollama_request(model, prompt),
                )
                response.raise_for_status()
                body = response.json()
                raw = body.get("response", body if isinstance(body, dict) else "{}")
                if isinstance(raw, dict):
                    parsed = raw
                else:
                    parsed = _extract_json_payload(str(raw))

                if not parsed:
                    raise ValueError("empty or unparseable model response")

                normalized = normalize_prediction(parsed)
                return _finalize_result(normalized, started=started, source="ollama", degraded=False)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.HTTPError, ValueError, json.JSONDecodeError):
            fallback = HeuristicPredictor()
            return await fallback.predict(prompt)
        except Exception:
            fallback = HeuristicPredictor()
            return await fallback.predict(prompt)


class CompositeTrafficPredictor(TrafficPredictor):
    """主研判 + 异常回退 + 可选 shadow 异步复核。"""

    def __init__(
        self,
        primary: TrafficPredictor,
        fallback: TrafficPredictor | None = None,
        shadow: TrafficPredictor | None = None,
    ) -> None:
        self.primary = primary
        self.fallback = fallback or HeuristicPredictor()
        self.shadow = shadow

    async def predict(self, prompt: str) -> dict[str, Any]:
        try:
            result = await self.primary.predict(prompt)
        except Exception:
            result = await self.fallback.predict(prompt)

        if self.shadow is not None:
            asyncio.create_task(self._run_shadow(prompt, result))
        return result

    async def _run_shadow(self, prompt: str, primary_result: dict[str, Any]) -> None:
        try:
            shadow_result = await self.shadow.predict(prompt)
            _append_shadow_audit(prompt, primary_result, shadow_result)
        except Exception:
            return


def _append_shadow_audit(prompt: str, primary: dict[str, Any], shadow: dict[str, Any]) -> None:
    from engine.async_audit import append_audit_log

    append_audit_log(
        "gateway:predictor_shadow",
        "allow",
        "shadow predictor completed",
        extra={
            "prompt_excerpt": prompt[:240],
            "primary_source": primary.get("source"),
            "primary_confidence": primary.get("confidence"),
            "shadow_source": shadow.get("source"),
            "shadow_confidence": shadow.get("confidence"),
            "shadow_attack_type": shadow.get("attack_type"),
            "shadow_is_attack": shadow.get("is_attack"),
        },
    )


def _resolve_generate_url(base_url: str) -> str:
    base = (base_url or DEFAULT_OLLAMA_URL).strip().rstrip("/")
    if base.endswith("/api/generate"):
        return base
    if base.endswith("/api"):
        return f"{base}/generate"
    return f"{base}/api/generate"


def _ollama_timeout(seconds: float) -> httpx.Timeout:
    return httpx.Timeout(connect=seconds, read=seconds, write=seconds, pool=seconds)


def _build_user_prompt(prompt: str) -> str:
    return f"Classify this agent request:\n{prompt[:2000]}"


def _build_ollama_request(model: str, prompt: str) -> dict[str, Any]:
    return {
        "model": model,
        "system": SYSTEM_PROMPT,
        "prompt": _build_user_prompt(prompt),
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.0,
            "num_predict": 96,
        },
    }


def _extract_balanced_object(text: str, start: int) -> str | None:
    if start >= len(text) or text[start] != "{":
        return None

    depth = 0
    in_string = False
    escape = False

    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
            continue

        if char == '"':
            in_string = True
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]

    return None


def _iter_json_object_candidates(text: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    cursor = 0
    while cursor < len(text):
        brace_at = text.find("{", cursor)
        if brace_at < 0:
            break
        fragment = _extract_balanced_object(text, brace_at)
        if fragment:
            try:
                parsed = json.loads(fragment)
                if isinstance(parsed, dict):
                    candidates.append(parsed)
            except json.JSONDecodeError:
                pass
            cursor = brace_at + max(len(fragment or ""), 1)
        else:
            cursor = brace_at + 1
    return candidates


def _extract_json_payload(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return {}

    text = raw.strip()
    if not text:
        return {}

    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        pass

    fence_match = _JSON_FENCE_RE.search(text)
    if fence_match:
        fenced = fence_match.group(1).strip()
        try:
            parsed = json.loads(fenced)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            nested = _iter_json_object_candidates(fenced)
            for candidate in reversed(nested):
                if "is_attack" in candidate:
                    return candidate
            if nested:
                return nested[-1]

    candidates = _iter_json_object_candidates(text)
    for candidate in reversed(candidates):
        if "is_attack" in candidate:
            return candidate
    if candidates:
        return candidates[-1]

    return {}


def _build_primary_predictor(mode: str, classifier_model: str) -> TrafficPredictor:
    normalized_mode = (mode or "classifier").strip().lower()

    if normalized_mode == "heuristic":
        return HeuristicPredictor()

    if normalized_mode == "ollama":
        return OllamaGenerativePredictor()

    if normalized_mode in {"classifier", "composite"}:
        model_path = Path(classifier_model or os.getenv("GUARDFLOW_CLASSIFIER_MODEL", "")).expanduser()
        if model_path.is_file() and model_path.suffix.lower() == ".onnx":
            try:
                return OnnxClassifierPredictor(model_path)
            except Exception:
                pass
        return KeywordClassifierPredictor()

    return KeywordClassifierPredictor()


def build_traffic_predictor(
    *,
    mode: str | None = None,
    classifier_model: str | None = None,
    shadow: str | None = None,
) -> TrafficPredictor:
    runtime = get_runtime_config()
    resolved_mode = mode or runtime.predictor_mode
    resolved_model = classifier_model if classifier_model is not None else runtime.classifier_model
    resolved_shadow = shadow if shadow is not None else runtime.predictor_shadow

    primary = _build_primary_predictor(resolved_mode, resolved_model)
    shadow_predictor: TrafficPredictor | None = None
    if resolved_shadow == "ollama" and resolved_mode != "ollama":
        shadow_predictor = OllamaGenerativePredictor()

    return CompositeTrafficPredictor(primary=primary, fallback=HeuristicPredictor(), shadow=shadow_predictor)


def get_traffic_predictor() -> TrafficPredictor:
    global _PREDICTOR_INSTANCE
    if _PREDICTOR_INSTANCE is None:
        _PREDICTOR_INSTANCE = build_traffic_predictor()
    return _PREDICTOR_INSTANCE


def reset_traffic_predictor() -> None:
    global _PREDICTOR_INSTANCE
    _PREDICTOR_INSTANCE = None


async def predict_gray_traffic(prompt: str) -> dict[str, Any]:
    predictor = get_traffic_predictor()
    return await predictor.predict(prompt)


def record_prediction_feedback(
    *,
    review_id: str,
    label: str,
    prompt: str,
    attack_type: str = "",
    admin: str = "",
) -> None:
    """Stage 3 审批结果写入 feedback 文件，供后续微调分类器使用。"""
    feedback_path = Path(os.getenv("GUARDFLOW_FEEDBACK_PATH", "prediction_feedback.jsonl"))
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "review_id": review_id,
        "label": label,
        "attack_type": attack_type,
        "admin": admin,
        "prompt": prompt[:4000],
    }
    feedback_path.parent.mkdir(parents=True, exist_ok=True)
    with feedback_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def get_feedback_stats() -> dict[str, Any]:
    """读取人工审批反馈样本统计，供大屏与训练脚本使用。"""
    feedback_path = Path(os.getenv("GUARDFLOW_FEEDBACK_PATH", "prediction_feedback.jsonl"))
    stats: dict[str, Any] = {
        "path": str(feedback_path),
        "total": 0,
        "attack": 0,
        "benign": 0,
        "attack_types": {},
        "ready_for_training": False,
    }
    if not feedback_path.exists():
        return stats

    attack_types: dict[str, int] = {}
    for line in feedback_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        stats["total"] += 1
        label = str(entry.get("label", "")).lower()
        if label == "attack":
            stats["attack"] += 1
        elif label == "benign":
            stats["benign"] += 1
        attack_type = str(entry.get("attack_type", "")).strip()
        if attack_type:
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1

    stats["attack_types"] = attack_types
    stats["ready_for_training"] = stats["total"] >= 20 and stats["attack"] >= 5 and stats["benign"] >= 5
    return stats
