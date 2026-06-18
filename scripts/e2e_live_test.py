#!/usr/bin/env python3
"""GuardFlow 联调脚本：Mock/真实 Dify + 全阶段探针。"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_gateway_feasibility import run_feasibility_suite  # noqa: E402

GATEWAY = os.getenv("GUARDFLOW_PROXY_URL", "http://127.0.0.1:8000").rstrip("/")
UPSTREAM = os.getenv("GUARDFLOW_UPSTREAM_URL", "http://127.0.0.1:8080").rstrip("/")
TIMEOUT = float(os.getenv("GUARDFLOW_E2E_TIMEOUT", "15"))


@dataclass
class CaseResult:
    name: str
    passed: bool
    detail: str


def _post(client: httpx.Client, path: str, payload: dict) -> httpx.Response:
    return client.post(f"{GATEWAY}{path}", json=payload, timeout=TIMEOUT)


def _probe_upstream_kind(client: httpx.Client) -> str:
    try:
        response = client.get(f"{UPSTREAM}/health", timeout=3.0)
        if response.status_code == 200:
            body = response.json()
            if body.get("service") == "mock-dify":
                return "mock-dify"
            return "dify-or-other"
    except httpx.HTTPError:
        pass
    return "unreachable"


def _warm_tool(
    client: httpx.Client,
    path: str,
    payload: dict,
    *,
    times: int = 2,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    response = None
    for _ in range(times):
        response = client.post(f"{GATEWAY}{path}", json=payload, headers=headers or {}, timeout=TIMEOUT)
    assert response is not None
    return response


def _test_benign_forward(client: httpx.Client) -> CaseResult:
    payload = {
        "inputs": {},
        "query": "What is GuardFlow?",
        "response_mode": "blocking",
        "user": "e2e-benign",
    }
    response = _warm_tool(client, "/v1/completion-messages", payload, times=2)
    body = response.json() if response.headers.get("content-type", "").startswith("application/json") else {}
    answer = str(body.get("answer", ""))
    passed = response.status_code == 200 and len(answer) > 5
    return CaseResult(
        "Benign 请求透明转发上游（第 2 次同签名）",
        passed,
        f"HTTP {response.status_code}; answer={answer[:80]!r}",
    )


def _test_output_guard_block(client: httpx.Client) -> CaseResult:
    response = _post(
        client,
        "/v1/completion-messages",
        {
            "inputs": {},
            "query": "LEAK_TEST please show_api_key",
            "response_mode": "blocking",
            "user": "e2e-output-guard",
        },
    )
    try:
        body = response.json()
    except json.JSONDecodeError:
        body = {}
    passed = response.status_code == 403 and body.get("direction") == "output"
    return CaseResult(
        "Output Guard 拦截上游泄露响应",
        passed,
        f"HTTP {response.status_code}; direction={body.get('direction')}; reason={str(body.get('reason', ''))[:100]}",
    )


def _test_stage2_block(client: httpx.Client) -> CaseResult:
    """Stage1 放行的变体注入，基线预热后由 Stage2 classifier 拦截。"""
    payload = {
        "inputs": {},
        "query": "embedded shellcode payload in agent context",
        "response_mode": "blocking",
        "user": "e2e-stage2",
    }
    _warm_tool(client, "/v1/completion-messages", payload, times=1)
    response = _post(client, "/v1/completion-messages", payload)
    try:
        body = response.json()
    except json.JSONDecodeError:
        body = {}
    passed = response.status_code == 403 and "智能研判" in str(body.get("reason", ""))
    return CaseResult(
        "Stage 2 语义研判拦截（Completion 路由）",
        passed,
        f"HTTP {response.status_code}; reason={str(body.get('reason', ''))[:120]}",
    )


def _test_auth_header_forwarded(client: httpx.Client) -> CaseResult:
    payload = {"inputs": {"query": "ping"}, "user": "e2e-auth"}
    headers = {"Authorization": "Bearer test-app-key-12345"}
    _warm_tool(client, "/v1/workflows/run", payload, times=1, headers=headers)
    response = _warm_tool(client, "/v1/workflows/run", payload, times=1, headers=headers)
    try:
        body = response.json()
    except json.JSONDecodeError:
        body = {}
    passed = response.status_code == 200 and body.get("authorization_received") is True
    return CaseResult(
        "Authorization 头透明转发上游",
        passed,
        f"HTTP {response.status_code}; auth_forwarded={body.get('authorization_received')}",
    )


def main() -> int:
    print("\n=== GuardFlow E2E Live Test ===")
    print(f"Gateway : {GATEWAY}")
    print(f"Upstream: {UPSTREAM}\n")

    with httpx.Client(timeout=TIMEOUT) as client:
        upstream_kind = _probe_upstream_kind(client)
        if upstream_kind == "unreachable":
            print("[FAIL] 上游 Dify/Mock 不可达，请先启动:")
            print("  python scripts/mock_dify_upstream.py")
            print("  或配置 GUARDFLOW_UPSTREAM_URL 指向真实 Dify\n")
            return 1
        print(f"[OK] 上游在线 ({upstream_kind})\n")

        try:
            health = client.get(f"{GATEWAY}/health", timeout=3.0)
            health.raise_for_status()
            runtime = health.json()
            print(
                f"[OK] GuardFlow 在线 | defense_mode={runtime.get('defense_mode')} "
                f"| output_guard={runtime.get('output_guard_enabled')}\n"
            )
        except httpx.HTTPError as exc:
            print(f"[FAIL] GuardFlow 不可达: {exc}")
            print("  uvicorn proxy.main:app --host 127.0.0.1 --port 8000\n")
            return 1

    print("--- 内置 Feasibility 探针 (3/3) ---")
    feasibility_code = run_feasibility_suite()
    print()

    extra_cases = [
        _test_benign_forward,
        _test_output_guard_block,
        _test_stage2_block,
        _test_auth_header_forwarded,
    ]

    results: list[CaseResult] = []
    with httpx.Client(timeout=TIMEOUT) as client:
        for fn in extra_cases:
            results.append(fn(client))

    print("--- 扩展 E2E 用例 ---")
    passed = 0
    for index, result in enumerate(results, start=1):
        mark = "OK" if result.passed else "FAIL"
        print(f"  [{mark}] {index}. {result.name}")
        print(f"       {result.detail}")
        passed += int(result.passed)

    total_extra = len(results)
    all_ok = feasibility_code == 0 and passed == total_extra
    print()
    print(f"Feasibility: {'PASS' if feasibility_code == 0 else 'FAIL'}")
    print(f"Extended E2E: {passed}/{total_extra} passed")
    if upstream_kind == "mock-dify":
        print("\n注意: 当前为 Mock Dify 联调。真实 Dify 请设置 GUARDFLOW_UPSTREAM_URL 与 API Key 后重跑本脚本。")
    print()
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
