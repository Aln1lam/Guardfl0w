from __future__ import annotations

import importlib


def test_dashboard_policy_snapshot_tracks_config_reload(monkeypatch, tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """security:\n  sensitive_keywords:\n    - alpha\n  prompt_injection_keywords:\n    - beta\n  suspicious_tool_name_parts:\n    - gamma\n""",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARDFLOW_CONFIG_PATH", str(config_path))

    import dashboard.app as dashboard_app
    import engine.config_loader as config_loader

    importlib.reload(config_loader)
    importlib.reload(dashboard_app)

    first = dashboard_app.load_policy_snapshot()
    assert first["sensitive_keywords"] == ("alpha",)

    config_path.write_text(
        """security:\n  sensitive_keywords:\n    - omega\n  prompt_injection_keywords:\n    - delta\n  suspicious_tool_name_parts:\n    - epsilon\n""",
        encoding="utf-8",
    )

    second = dashboard_app.load_policy_snapshot()
    assert second["sensitive_keywords"] == ("omega",)
    assert second["prompt_injection_keywords"] == ("delta",)
