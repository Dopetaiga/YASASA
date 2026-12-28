"""Load one flat audit and experiment configuration without ambient settings sources."""

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import ConfigDict, Field, NonNegativeInt, Strict, TypeAdapter
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource

from ..config import _STRICT_BOOL_KEYS, _STRICT_INT_KEYS, Settings, _read_yaml, _strict_env_value
from ..models import json_sha256
from .models import _Record

_Budget = Annotated[NonNegativeInt, Strict()]
_AgentSteps = Annotated[int, Field(ge=1, le=20), Strict()]
_budget_pair = TypeAdapter(tuple[_Budget, _Budget], config=ConfigDict(hide_input_in_errors=True))

ProposerMode = Literal["agent", "deterministic"]


class _AuditSettings(Settings):
    """All sources have already been merged by the experiment loader."""

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        **other_sources: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (init_settings,)


class ExperimentSettings(_Record):
    audit: Settings
    eval_max_llm_calls: _Budget = 100
    eval_max_total_tokens: _Budget = 500_000
    evolve_max_llm_calls: _Budget = 150
    evolve_max_total_tokens: _Budget = 800_000
    proposer_mode: ProposerMode = "agent"
    evolve_agent_max_steps: _AgentSteps = 6

    def redacted_dict(self) -> dict[str, Any]:
        return {
            "audit": self.audit.redacted_dict(),
            **self.model_dump(mode="json", exclude={"audit"}),
        }

    def config_fingerprint(self) -> str:
        return json_sha256(self.redacted_dict())

    def audit_settings_for_budget(self, max_llm_calls: int, max_total_tokens: int) -> Settings:
        # model_copy does not validate updates. Validate before copying to retain secrets.
        calls, tokens = _budget_pair.validate_python((max_llm_calls, max_total_tokens))
        return self.audit.model_copy(
            deep=True, update={"max_llm_calls": calls, "max_total_tokens": tokens}
        )


_EXPERIMENT_INT_KEYS = frozenset(
    {
        "eval_max_llm_calls",
        "eval_max_total_tokens",
        "evolve_max_llm_calls",
        "evolve_max_total_tokens",
        "evolve_agent_max_steps",
    }
)
_EXPERIMENT_STR_KEYS = frozenset({"proposer_mode"})
_EXPERIMENT_KEYS = _EXPERIMENT_INT_KEYS | _EXPERIMENT_STR_KEYS
_ALLOWED_KEYS = Settings.model_fields.keys() | _EXPERIMENT_KEYS
_PREFIX = "YASA_AGENT_"


def _check_keys(values: Mapping[str, Any]) -> None:
    for key in values:
        if key not in _ALLOWED_KEYS:
            raise ValueError(f"Unknown configuration field: {key}")


_INT_SETTINGS_KEYS = frozenset(
    {
        *_STRICT_INT_KEYS,
        "yasa_mem_limit_delta_mb",
        "yasa_timeout_seconds",
        "slice_max_chars",
        "slice_max_func_lines",
        "max_llm_calls",
        "max_total_tokens",
        "max_output_tokens",
        "critic_max_steps",
        "max_fallback_candidates",
    }
)
_BOOL_SETTINGS_KEYS = _STRICT_BOOL_KEYS | {"allow_external_source_transfer"}


def _env_value(key: str, value: str) -> Any:
    try:
        if key in _STRICT_INT_KEYS or key in _STRICT_BOOL_KEYS:
            return _strict_env_value(key, value)
        if key in {"fast", "strong", "excluded_dirs"}:
            return json.loads(value)
        if key in _EXPERIMENT_INT_KEYS or key in _INT_SETTINGS_KEYS:
            return int(value, 10)
        if key in _BOOL_SETTINGS_KEYS:
            lowered = value.strip().lower()
            if lowered in {"1", "true", "yes"}:
                return True
            if lowered in {"0", "false", "no"}:
                return False
            raise ValueError("invalid bool")
    except ValueError:
        raise ValueError(f"Invalid environment variable {_PREFIX}{key.upper()}") from None
    return value


def load_experiment_config(
    yaml_path: str | Path | None = None,
    *,
    cli: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> ExperimentSettings:
    """Resolve each field from CLI, environment, YAML and defaults in that order."""
    env = {
        key[len(_PREFIX) :].lower(): value
        for key, value in (os.environ if environ is None else environ).items()
        if key.upper().startswith(_PREFIX)
    }
    _check_keys(env)
    _check_keys(cli or {})
    overrides = {key: value for key, value in (cli or {}).items() if value is not None}
    if yaml_path is not None:
        overrides["yaml_path"] = yaml_path
    path = overrides.get("yaml_path", env.get("yaml_path"))
    if path is not None and not isinstance(path, (str, Path)):
        raise ValueError("Expected a YAML file path")
    values = _read_yaml(Path(path)) if path is not None else {}
    _check_keys(values)
    values.update({k: _env_value(k, v) for k, v in env.items() if k not in overrides})
    values.update(overrides)
    # The path selects a source. It is never an input to the nested Settings loader.
    values.pop("yaml_path", None)

    exp_fields = {key: values.pop(key) for key in _EXPERIMENT_KEYS if key in values}
    for key, value in values.items():
        if key in _INT_SETTINGS_KEYS and type(value) is not int:
            raise ValueError(f"Expected an integer for {key}")
        if key in _BOOL_SETTINGS_KEYS and type(value) is not bool:
            raise ValueError(f"Expected a boolean for {key}")
    return ExperimentSettings(audit=_AuditSettings(**values), **exp_fields)
