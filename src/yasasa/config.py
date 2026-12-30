"""Validated settings. Endpoint lists are ordered, with the primary first."""

from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit, urlunsplit

import yaml
from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    SecretStr,
    Strict,
    StrictBool,
    field_serializer,
    field_validator,
)
from pydantic_settings import (
    BaseSettings,
    InitSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from .languages import LanguageChoice, normalize_language_choice
from .models import json_sha256

_TOOL_DIR = Path("~/.yasa-agent/tools/linux-x86-64/yasa")
_REQUIRED_EXCLUSIONS = (".git", ".yasa-cache")
_STRICT_INT_KEYS = frozenset(
    {"max_readonly_calls_per_turn", "locator_max_steps", "recon_max_steps"}
)
_STRICT_BOOL_KEYS = frozenset(
    {
        "enable_fast_locator",
        "enable_falsifier",
        "early_stop_disproved",
        "rule_overlay_include_entrypoints",
    }
)


def _strict_env_value(key: str, value: str) -> int | bool:
    """Decode only environment strings, leaving YAML and CLI types for strict validation."""
    if isinstance(value, str):
        normalized = value.strip().lower()
        if key in _STRICT_BOOL_KEYS:
            if normalized in {"true", "false", "1", "0"}:
                return normalized in {"true", "1"}
        elif normalized.isascii() and normalized.isdecimal():
            return int(normalized)
    raise ValueError(f"Invalid environment variable YASASA_{key.upper()}")


class Endpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    base_url: AnyHttpUrl = Field(repr=False)
    model: str = Field(pattern=r"\S")
    reasoning_effort: Literal["minimal", "low", "medium", "high"] | None = None
    api_key: SecretStr | None = Field(default=None, repr=False, exclude=True)
    headers: dict[str, SecretStr] = Field(default_factory=dict, repr=False, exclude=True)
    params: dict[str, SecretStr] = Field(default_factory=dict, repr=False, exclude=True)

    @field_serializer("base_url")
    def public_url(self, value: AnyHttpUrl) -> str:
        # Expose only endpoint identity. Omit userinfo, query, fragment and custom fields.
        url = urlsplit(str(value))
        host = url.netloc.rsplit("@", 1)[-1]
        return urlunsplit((url.scheme, host, url.path, "", ""))

    def public_dict(self) -> dict[str, Any]:
        dumped = self.model_dump(mode="json")
        if dumped.get("reasoning_effort") is None:
            dumped.pop("reasoning_effort", None)
        return dumped


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.expanduser().read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeError):
        raise ValueError(f"Invalid YAML in {path}") from None
    if data is None:
        return {}
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise ValueError(f"Expected a settings mapping in {path}")
    return data


class Settings(BaseSettings):
    """Use YASASA_<FIELD> for environment overrides and JSON for lists."""

    model_config = SettingsConfigDict(
        env_prefix="YASASA_", extra="forbid", hide_input_in_errors=True
    )

    yaml_path: Path | None = Field(default=None, exclude=True)
    yasa_path: Path = _TOOL_DIR / "yasa"
    uast4py_path: Path = _TOOL_DIR / "deps/uast4py"
    language: LanguageChoice = "auto"
    excluded_dirs: tuple[str, ...] = (
        "tests",
        "test",
        "__tests__",
        "docs",
        ".venv",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        ".next",
        "coverage",
    )
    yasa_mem_limit_delta_mb: PositiveInt = 512
    yasa_timeout_seconds: PositiveInt = 120
    slice_max_chars: int = Field(default=12_000, gt=0, le=12_000)
    slice_max_func_lines: PositiveInt = 120
    fast: list[Endpoint] = Field(default_factory=list)
    strong: list[Endpoint] = Field(default_factory=list)
    max_llm_calls: NonNegativeInt = 20
    max_total_tokens: NonNegativeInt = 100_000
    max_output_tokens: PositiveInt = 2_048
    audit_mode: Literal["single_shot", "agent"] = "agent"
    audit_profile: Literal["default", "agent"] = "default"
    map_model_tier: Literal["fast", "strong"] = "strong"
    enable_falsifier: StrictBool = False
    early_stop_disproved: StrictBool = True
    critic_max_steps: PositiveInt = 8
    max_readonly_calls_per_turn: Annotated[int, Field(ge=1, le=16), Strict()] = 8
    enable_fast_locator: StrictBool = False
    locator_max_steps: Annotated[int, Field(ge=1, le=6), Strict()] = 4
    sink_fallback_mode: Literal["timeout_only", "auto", "always", "off"] = "timeout_only"
    max_fallback_candidates: Annotated[int, Field(ge=1, le=50), Strict()] = 10
    rule_overlay_mode: Literal["off", "auto"] = "off"
    rule_overlay_include_entrypoints: StrictBool = False
    recon_max_steps: Annotated[int, Field(ge=1, le=12), Strict()] = 6
    allow_external_source_transfer: bool = False
    cache_path: Path = Path("~/.yasa-cache/gateway_cache.db")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        init = init_settings()
        env = env_settings()
        for key in _STRICT_INT_KEYS | _STRICT_BOOL_KEYS:
            if key in env and key not in init:
                env[key] = _strict_env_value(key, env[key])
        env_source = InitSettingsSource(settings_cls, env)
        path = init.get("yaml_path") or env.get("yaml_path")
        if path is None:
            return init_settings, env_source
        return init_settings, env_source, InitSettingsSource(settings_cls, _read_yaml(Path(path)))

    @field_validator("yasa_path", "uast4py_path", "cache_path")
    @classmethod
    def expand_home(cls, path: Path) -> Path:
        return path.expanduser()

    @field_validator("language", mode="before")
    @classmethod
    def normalize_language(cls, value: Any) -> Any:
        if isinstance(value, str):
            return normalize_language_choice(value)
        return value

    @field_validator("excluded_dirs")
    @classmethod
    def required_exclusions(cls, dirs: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*dirs, *_REQUIRED_EXCLUSIONS)))

    def cache_path_for(self, target: Path) -> Path:
        path = self.cache_path.resolve()
        if path.is_relative_to(target.expanduser().resolve()):
            raise ValueError("cache_path must be outside the target directory")
        return path

    def redacted_dict(self) -> dict[str, Any]:
        dumped = self.model_dump(mode="json")
        dumped["fast"] = [ep.public_dict() for ep in self.fast]
        dumped["strong"] = [ep.public_dict() for ep in self.strong]
        return dumped

    def config_fingerprint(self) -> str:
        return json_sha256(self.redacted_dict())


def load_config(
    yaml_path: str | Path | None = None, *, cli: Mapping[str, Any] | None = None
) -> Settings:
    """Omitted CLI options must not override values from lower-priority sources."""
    overrides = {key: value for key, value in (cli or {}).items() if value is not None}
    if yaml_path is not None:
        overrides["yaml_path"] = Path(yaml_path)
    return Settings(**overrides)


def load_doctor_config(
    yaml_path: str | Path | None = None,
    *,
    cli: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Load Settings for doctor, tolerating known experiment fields in mixed YAML."""
    from .eval.config import load_experiment_config

    exp_settings = load_experiment_config(yaml_path, cli=cli, environ=environ)
    return exp_settings.audit
