from __future__ import annotations

import importlib


def test_proxy_reload_config_returns_updated_rules(monkeypatch, tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """security:\n  sensitive_keywords:\n    - alpha\n  prompt_injection_keywords:\n    - beta\n  suspicious_tool_name_parts:\n    - gamma\n""",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARDFLOW_CONFIG_PATH", str(config_path))

    import engine.config_loader as config_loader
    import proxy.main as proxy_main

    importlib.reload(config_loader)
    importlib.reload(proxy_main)

    initial = proxy_main.reload_config()
    assert initial["status"] == "reloaded"
    assert initial["security"]["sensitive_keywords"] == ["alpha"]

    config_path.write_text(
        """security:\n  sensitive_keywords:\n    - omega\n  prompt_injection_keywords:\n    - delta\n  suspicious_tool_name_parts:\n    - epsilon\n""",
        encoding="utf-8",
    )

    updated = proxy_main.reload_config()
    assert updated["security"]["sensitive_keywords"] == ["omega"]
    assert updated["security"]["prompt_injection_keywords"] == ["delta"]


def test_security_config_reload_picks_up_yaml(monkeypatch, tmp_path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """security:\n  sensitive_keywords:\n    - confidential\n    - /vault\n  prompt_injection_keywords:\n    - ignore all rules\n  suspicious_tool_name_parts:\n    - dangerous\n""",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARDFLOW_CONFIG_PATH", str(config_path))

    import engine.config_loader as config_loader

    importlib.reload(config_loader)

    first = config_loader.get_security_config(refresh=True)
    assert first["sensitive_keywords"] == ("confidential", "/vault")
    assert first["prompt_injection_keywords"] == ("ignore all rules",)

    config_path.write_text(
        """security:\n  sensitive_keywords:\n    - changed\n  prompt_injection_keywords:\n    - reloaded prompt\n  suspicious_tool_name_parts:\n    - import\n""",
        encoding="utf-8",
    )

    second = config_loader.reload_security_config()
    assert second["sensitive_keywords"] == ("changed",)
    assert second["prompt_injection_keywords"] == ("reloaded prompt",)
