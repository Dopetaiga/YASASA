import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from pydantic import ValidationError

from yasasa.config import Settings
from yasasa.eval import ExperimentSettings, load_experiment_config
from yasasa.models import json_sha256


def test_defaults() -> None:
    config = load_experiment_config(environ={})
    assert isinstance(config, ExperimentSettings)
    assert isinstance(config.audit, Settings)
    assert config.eval_max_llm_calls == 100
    assert config.eval_max_total_tokens == 500_000
    assert config.evolve_max_llm_calls == 150
    assert config.evolve_max_total_tokens == 800_000
    assert config.audit.yasa_timeout_seconds == 120
    assert config.audit.max_readonly_calls_per_turn == 8
    assert config.audit.locator_max_steps == 4
    assert config.audit.enable_fast_locator is False


@pytest.mark.parametrize(
    ("raw", "enabled"), [("true", True), ("1", True), ("false", False), ("0", False)]
)
def test_locator_environment(raw: str, enabled: bool) -> None:
    env = {
        "YASASA_MAX_READONLY_CALLS_PER_TURN": "16",
        "YASASA_LOCATOR_MAX_STEPS": "1",
        "YASASA_ENABLE_FAST_LOCATOR": raw,
    }
    config = load_experiment_config(environ=env)
    assert config.audit.max_readonly_calls_per_turn == 16
    assert config.audit.locator_max_steps == 1
    assert config.audit.enable_fast_locator is enabled
    other = load_experiment_config(cli={"enable_fast_locator": not enabled}, environ=env)
    assert config.config_fingerprint() != other.config_fingerprint()


def test_mixed_yaml_and_field_priority(tmp_path: Path) -> None:
    path = tmp_path / "mixed.yaml"
    path.write_text(
        "eval_max_llm_calls: 20\neval_max_total_tokens: 42\nevolve_max_llm_calls: 3\n"
        "max_llm_calls: 7\nyasa_timeout_seconds: 12\nslice_max_chars: 4000\n"
        "fast: [{base_url: 'https://example.org/v1', model: yaml, api_key: dummy}]\n",
        encoding="utf-8",
    )
    env = {
        "YASASA_YAML_PATH": str(tmp_path / "nonexistent"),
        "YASASA_EVAL_MAX_LLM_CALLS": "10",
        "YASASA_EVAL_MAX_TOTAL_TOKENS": "0",
        "YASASA_MAX_LLM_CALLS": "3",
        "YASASA_YASA_TIMEOUT_SECONDS": "45",
        "YASASA_FAST": '[{"base_url":"https://example.org/v1","model":"env"}]',
        "YASASA_EXCLUDED_DIRS": '["docs"]',
        "UNRELATED": "ignored",
    }
    cli = {
        "eval_max_llm_calls": 0,
        "eval_max_total_tokens": None,
        "yasa_timeout_seconds": None,
        "max_llm_calls": 0,
    }
    config = load_experiment_config(path, cli=cli, environ=env)
    assert (config.eval_max_llm_calls, config.eval_max_total_tokens) == (0, 0)
    assert (config.evolve_max_llm_calls, config.evolve_max_total_tokens) == (3, 800_000)
    assert config.audit.max_llm_calls == 0
    assert config.audit.yasa_timeout_seconds == 45
    assert config.audit.slice_max_chars == 4000
    assert config.audit.excluded_dirs == ("docs", ".git", ".yasa-cache")
    assert config.audit.fast[0].model == "env"
    assert config.audit.fast[0].api_key is None
    assert not hasattr(config.audit, "eval_max_llm_calls")


def test_yaml_from_environment_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "mixed.yaml"
    path.write_text("evolve_max_total_tokens: 0\nyasa_timeout_seconds: 9\n", encoding="utf-8")
    for key in os.environ:
        if key.upper().startswith("YASASA_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("YASASA_YAML_PATH", str(path))
    monkeypatch.setenv("YASASA_MAX_TOTAL_TOKENS", "8")
    before = dict(os.environ)
    with patch.object(yaml, "safe_load", wraps=yaml.safe_load) as read:
        config = load_experiment_config()
        assert config.audit.yaml_path is None
        assert config.evolve_max_total_tokens == 0
        assert config.audit.yasa_timeout_seconds == 9
        assert config.audit.max_total_tokens == 8
        isolated = load_experiment_config(environ={})
        assert isolated.audit.max_total_tokens == 100_000
        assert isolated.audit.yasa_timeout_seconds == 120
        read.assert_called_once()
    assert dict(os.environ) == before


@pytest.mark.parametrize(
    "content",
    [
        "[",
        "- invalid",
        "1: invalid",
        "eval_max_llm_call: 1",
        "audit: {max_llm_calls: 1}",
        "evolve_max_total_tokens: {value: 1}",
        "eval_max_total_tokens: -1",
        "eval_max_llm_calls: true",
        "evolve_max_llm_calls: 1.5",
        "max_total_tokens: -1",
        "max_llm_calls: false",
        "max_readonly_calls_per_turn: true",
        "locator_max_steps: false",
        "locator_max_steps: 2.0",
        "enable_fast_locator: 1",
        "enable_fast_locator: 'true'",
        "yasa_timeout_seconds: 0",
        "strong: [{base_url: 'https://example.org', model: m, unknown: 1}]",
    ],
)
def test_invalid_yaml(tmp_path: Path, content: str) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_experiment_config(path, environ={})


@pytest.mark.parametrize(
    "env",
    [
        {"YASASA_UNKNOWN": "1"},
        {"YASASA_MAX_READONLY_CALLS_PER_TURN": "false"},
        {"YASASA_LOCATOR_MAX_STEPS": "1.0"},
        {"YASASA_ENABLE_FAST_LOCATOR": "yes"},
        {"YASASA_ENABLE_FAST_LOCATOR": "private-value"},
        {"YASASA_FAST": "[private-value"},
        {"YASASA_STRONG": "{}"},
        {"YASASA_EVOLVE_MAX_LLM_CALLS": "-1"},
        {"YASASA_EVAL_MAX_TOTAL_TOKENS": "private-value"},
    ],
)
def test_invalid_env(env: dict[str, str]) -> None:
    with pytest.raises(ValueError) as exc:
        load_experiment_config(environ=env)
    assert "private-value" not in str(exc.value)


def test_unknown_cli_and_invalid_values() -> None:
    for cli in ({"unknown": 1}, {"audit": {}}, {"eval_max_total_tokens": "private-value"}):
        with pytest.raises(ValueError) as exc:
            load_experiment_config(cli=cli, environ={})
        assert "private-value" not in str(exc.value)


def test_fingerprint_and_budget_copy(tmp_path: Path) -> None:
    def config(secret: str, budget: int = 3) -> ExperimentSettings:
        path = tmp_path / f"{secret}.yaml"
        path.write_text(
            f"# {secret}\nfast:\n  - model: primary\n"
            f"    base_url: https://user:{secret}@example.org/v1?token={secret}#{secret}\n"
            f"    api_key: {secret}\n    headers: {{Authorization: Bearer {secret}}}\n"
            f"    params: {{private: {secret}}}\n"
            f"evolve_max_llm_calls: {budget}\n",
            encoding="utf-8",
        )
        return load_experiment_config(path, environ={})

    settings = config("fake-secret")
    public = settings.redacted_dict()
    assert public["audit"] == settings.audit.redacted_dict()
    assert public["audit"]["fast"] == [{"model": "primary", "base_url": "https://example.org/v1"}]
    for item in ("fake-secret", "Authorization", "api_key", "private", "yaml_path"):
        assert item not in json.dumps(public)
    assert settings.config_fingerprint() == json_sha256(public)
    assert settings.config_fingerprint() == config("changed").config_fingerprint()
    assert settings.config_fingerprint() != config("changed", 0).config_fingerprint()

    audit = settings.audit_settings_for_budget(0, 55)
    assert (audit.max_llm_calls, audit.max_total_tokens) == (0, 55)
    assert (settings.audit.max_llm_calls, settings.audit.max_total_tokens) == (20, 100_000)
    assert audit.fast[0].api_key.get_secret_value() == "fake-secret"
    audit.fast[0].headers.clear()
    assert "Authorization" in settings.audit.fast[0].headers
    with pytest.raises(ValidationError) as exc:
        settings.audit_settings_for_budget(-12345, 0)
    assert "-12345" not in str(exc.value)
