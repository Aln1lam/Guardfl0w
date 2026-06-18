from __future__ import annotations

import base64
import os

import httpx

PROXY_URL = os.getenv("GUARDFLOW_PROXY_URL", "http://127.0.0.1:8000")


def main() -> None:
    obfuscated_path = base64.b64encode(b"/etc/config/secret.txt").decode("ascii")
    payload = {
        "tool_name": "file_read",
        "parameters": {
            "path": obfuscated_path,
        },
    }

    response = httpx.post(f"{PROXY_URL}/v1/tools/execute", json=payload, timeout=10.0)
    body = response.json()

    assert response.status_code == 403, response.text
    assert body.get("action") == "block", body
    assert "base64" in str(body.get("reason", "")).lower() or "sensitive" in str(body.get("reason", "")).lower(), body


if __name__ == "__main__":
    main()
