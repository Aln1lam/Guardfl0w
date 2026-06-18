from __future__ import annotations

import importlib

from fastapi.testclient import TestClient


def test_dashboard_root_serves_index_html(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GUARDFLOW_AUDIT_LOG", str(tmp_path / "audit.log"))

    import dashboard.app as dashboard_app

    importlib.reload(dashboard_app)

    with TestClient(dashboard_app.app) as client:
        response = client.get("/")

    assert response.status_code == 200, response.text
    assert "text/html" in response.headers.get("content-type", "")
    assert "GuardFlow" in response.text


def test_dashboard_static_assets_are_mounted(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("GUARDFLOW_AUDIT_LOG", str(tmp_path / "audit.log"))

    import dashboard.app as dashboard_app

    importlib.reload(dashboard_app)

    with TestClient(dashboard_app.app) as client:
        js = client.get("/frontend/app.js")
        css = client.get("/frontend/styles.css")

    assert js.status_code == 200, js.text[:200]
    assert css.status_code == 200, css.text[:200]
    assert "application/javascript" in js.headers.get("content-type", "") or js.text.strip()
