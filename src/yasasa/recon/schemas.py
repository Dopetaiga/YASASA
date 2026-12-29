"""Pure leaf contract for run-scoped rule_overlay_v1 artifacts.

Isolation boundary: imports only Python stdlib, pydantic, and yasasa.security so
report readers can reference overlay metadata/serializers without pulling in
execution-layer modules.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from yasasa.security import RedactionError, Redactor, contains_unredacted_credential

RULE_OVERLAY_SCHEMA_VERSION: Literal["rule_overlay_v1"] = "rule_overlay_v1"
RULE_OVERLAY_FILENAME = "rule_overlay.json"

MAX_OVERLAY_SOURCES = 20
MAX_OVERLAY_SINKS = 30
MAX_OVERLAY_SANITIZERS = 20
MAX_OVERLAY_ENTRYPOINTS = 20
MAX_OVERLAY_TOTAL_RULES = 60
MAX_OVERLAY_BYTES = 65_536

OverlayLanguage = Literal["python", "javascript", "go", "java", "php"]
RuleOverlayStatus = Literal["OFF", "APPLIED", "EMPTY", "CACHE_HIT", "FALLBACK_BASE"]

_FSIG_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_.$]{0,127}$")
_CWE_TAG_RE = re.compile(r"^CWE-[1-9][0-9]{0,4}(:[A-Za-z][A-Za-z0-9_]{0,47})?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_KIND_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
_CHECKER_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")

_HARD_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {"", "placeholder", "tbd", "todo", "pending", "待定", "占位"}
)
_EMPTYISH_WORDS: frozenset[str] = frozenset({"n/a", "na", "none", "null", "unknown", "无"})
_ANCHORED_STUB_PHRASE_RE = re.compile(
    r"^(?:placeholder|tbd|todo|to be determined)"
    r"(?:\s+(?:text|summary|rationale|reason|remediation|value|here|content))?$"
)
_SEMANTIC_CHAR_RE = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")

_STRICT_MODEL_CONFIG = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

StrictArgIndex = Annotated[int, Field(ge=0, le=15)]


def _normalize_stub_token(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text).strip().lower()
    return re.sub(r"^[\W_]+|[\W_]+$", "", collapsed)


def _validate_rationale(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) < 4 or len(cleaned) > 300:
        raise ValueError("rationale must be between 4 and 300 characters")
    if "\x00" in cleaned:
        raise ValueError("rationale must not contain NUL bytes")
    norm = _normalize_stub_token(cleaned)
    if (
        norm in _HARD_PLACEHOLDER_WORDS
        or norm in _EMPTYISH_WORDS
        or _ANCHORED_STUB_PHRASE_RE.match(norm)
        or len(_SEMANTIC_CHAR_RE.findall(cleaned)) < 4
    ):
        raise ValueError("rationale rejected as placeholder or non-substantive text")
    return cleaned


def _validate_rel_posix_path(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if (
        not cleaned
        or len(cleaned) > 260
        or "\x00" in cleaned
        or "\\" in cleaned
        or cleaned.startswith("/")
    ):
        raise ValueError(f"{field_name} must be a valid relative POSIX path")
    parts = cleaned.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError(f"{field_name} must not contain traversal or empty path segments")
    return cleaned


def _validate_anchor_quote(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 200 or "\x00" in cleaned:
        raise ValueError("anchor_symbol_or_quote must be 1..200 chars without NUL bytes")
    return cleaned


def _validate_fsig(value: str, field_name: str = "fsig") -> str:
    if "\x00" in value or not _FSIG_RE.fullmatch(value):
        raise ValueError(f"{field_name} must match ^[A-Za-z_$][A-Za-z0-9_.$]{{0,127}}$")
    return value


def _validate_cwe_tag(value: str) -> str:
    if "\x00" in value or not _CWE_TAG_RE.fullmatch(value):
        raise ValueError("cwe_tag must match ^CWE-[1-9][0-9]{0,4}(:[A-Za-z][A-Za-z0-9_]{0,47})?$")
    return value


class _OverlayAnchorMixin(BaseModel):
    model_config = _STRICT_MODEL_CONFIG

    rationale: str = Field(min_length=4, max_length=300)
    anchor_file: str = Field(min_length=1, max_length=260)
    anchor_line: int = Field(ge=1)
    anchor_symbol_or_quote: str = Field(min_length=1, max_length=200)

    @field_validator("rationale")
    @classmethod
    def _check_rationale(cls, v: str) -> str:
        return _validate_rationale(v)

    @field_validator("anchor_file")
    @classmethod
    def _check_anchor_file(cls, v: str) -> str:
        return _validate_rel_posix_path(v, "anchor_file")

    @field_validator("anchor_symbol_or_quote")
    @classmethod
    def _check_anchor_quote(cls, v: str) -> str:
        return _validate_anchor_quote(v)


class OverlaySourceRule(_OverlayAnchorMixin):
    """Dynamic taint source rule anchored to repository source."""

    yasa_kind: Literal["TaintSource"] = "TaintSource"
    path: str = Field(min_length=1, max_length=128)
    scope_file: str = Field(default="", max_length=260)
    scope_func: str = Field(default="", max_length=128)
    cwe_tag: str | None = None

    @field_validator("path")
    @classmethod
    def _check_path(cls, v: str) -> str:
        cleaned = v.strip()
        if (
            not cleaned
            or len(cleaned) > 128
            or "\x00" in cleaned
            or "\n" in cleaned
            or "\r" in cleaned
        ):
            raise ValueError("source path must be 1..128 single-line chars without NUL bytes")
        return cleaned

    @field_validator("scope_file")
    @classmethod
    def _check_scope_file(cls, v: str) -> str:
        if v == "":
            return ""
        return _validate_rel_posix_path(v, "scope_file")

    @field_validator("scope_func")
    @classmethod
    def _check_scope_func(cls, v: str) -> str:
        if v == "":
            return ""
        return _validate_fsig(v, "scope_func")

    @field_validator("cwe_tag")
    @classmethod
    def _check_cwe_tag(cls, v: str | None) -> str | None:
        return None if v is None else _validate_cwe_tag(v)


class OverlaySinkRule(_OverlayAnchorMixin):
    """Dynamic taint sink rule anchored to repository source."""

    yasa_kind: Literal["FuncCallTaintSink"] = "FuncCallTaintSink"
    fsig: str = Field(min_length=1, max_length=128)
    args: list[StrictArgIndex] | list[Literal["*"]] = Field(min_length=1)
    cwe_tag: str

    @field_validator("fsig")
    @classmethod
    def _check_fsig(cls, v: str) -> str:
        return _validate_fsig(v, "fsig")

    @field_validator("args")
    @classmethod
    def _check_args(cls, v: list[int] | list[Literal["*"]]) -> list[int] | list[Literal["*"]]:
        if not v:
            raise ValueError("args must be non-empty")
        if all(item == "*" for item in v):
            if len(v) != 1:
                raise ValueError('wildcard args must be exactly ["*"]')
            return ["*"]
        if any(type(item) is not int or not 0 <= item <= 15 for item in v):
            raise ValueError('args must be integers in 0..15 or ["*"]')
        return list(v)

    @field_validator("cwe_tag")
    @classmethod
    def _check_cwe_tag(cls, v: str) -> str:
        return _validate_cwe_tag(v)


class OverlaySanitizerRule(_OverlayAnchorMixin):
    """Dynamic taint sanitizer rule anchored to repository source."""

    yasa_kind: Literal["TaintSanitizer"] = "TaintSanitizer"
    fsig: str = Field(min_length=1, max_length=128)
    cwe_tag: str | None = None

    @field_validator("fsig")
    @classmethod
    def _check_fsig(cls, v: str) -> str:
        return _validate_fsig(v, "fsig")

    @field_validator("cwe_tag")
    @classmethod
    def _check_cwe_tag(cls, v: str | None) -> str | None:
        return None if v is None else _validate_cwe_tag(v)


class OverlayEntrypointRule(_OverlayAnchorMixin):
    """Dynamic entrypoint rule anchored to repository source."""

    kind: str = Field(min_length=1, max_length=32)
    file_path: str = Field(min_length=1, max_length=260)
    func_name: str = Field(min_length=1, max_length=128)

    @field_validator("kind")
    @classmethod
    def _check_kind(cls, v: str) -> str:
        if "\x00" in v or not _KIND_RE.fullmatch(v):
            raise ValueError("entrypoint kind must match ^[A-Za-z][A-Za-z0-9_-]{0,31}$")
        return v

    @field_validator("file_path")
    @classmethod
    def _check_file_path(cls, v: str) -> str:
        return _validate_rel_posix_path(v, "file_path")

    @field_validator("func_name")
    @classmethod
    def _check_func_name(cls, v: str) -> str:
        return _validate_fsig(v, "func_name")


class RuleOverlaySubmission(BaseModel):
    """Terminal payload submitted by the Stage 0 recon agent (no kernel metadata)."""

    model_config = _STRICT_MODEL_CONFIG

    sources: list[OverlaySourceRule] = Field(default_factory=list, max_length=MAX_OVERLAY_SOURCES)
    sinks: list[OverlaySinkRule] = Field(default_factory=list, max_length=MAX_OVERLAY_SINKS)
    sanitizers: list[OverlaySanitizerRule] = Field(
        default_factory=list, max_length=MAX_OVERLAY_SANITIZERS
    )
    entrypoints: list[OverlayEntrypointRule] = Field(
        default_factory=list, max_length=MAX_OVERLAY_ENTRYPOINTS
    )

    @model_validator(mode="after")
    def _check_total_count(self) -> RuleOverlaySubmission:
        total = len(self.sources) + len(self.sinks) + len(self.sanitizers) + len(self.entrypoints)
        if total > MAX_OVERLAY_TOTAL_RULES:
            raise ValueError(
                f"Total overlay rules ({total}) exceeds hard cap ({MAX_OVERLAY_TOTAL_RULES})"
            )
        return self


class RuleOverlay(BaseModel):
    """Run-scoped rule_overlay_v1 artifact contract."""

    model_config = _STRICT_MODEL_CONFIG

    schema_version: Literal["rule_overlay_v1"] = RULE_OVERLAY_SCHEMA_VERSION
    language: OverlayLanguage
    checker_ids: list[str] = Field(min_length=1, max_length=16)
    repo_fingerprint: str = Field(min_length=64, max_length=64)
    base_rule_bundle_hash: str = Field(min_length=64, max_length=64)
    model_used: str | None = Field(default=None, max_length=200)
    sources: list[OverlaySourceRule] = Field(default_factory=list, max_length=MAX_OVERLAY_SOURCES)
    sinks: list[OverlaySinkRule] = Field(default_factory=list, max_length=MAX_OVERLAY_SINKS)
    sanitizers: list[OverlaySanitizerRule] = Field(
        default_factory=list, max_length=MAX_OVERLAY_SANITIZERS
    )
    entrypoints: list[OverlayEntrypointRule] = Field(
        default_factory=list, max_length=MAX_OVERLAY_ENTRYPOINTS
    )

    @field_validator("checker_ids")
    @classmethod
    def _check_checker_ids(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("checker_ids must be non-empty")
        out: list[str] = []
        for cid in v:
            if "\x00" in cid or not _CHECKER_ID_RE.fullmatch(cid):
                raise ValueError("checker_ids entries must be valid identifiers")
            out.append(cid)
        return out

    @field_validator("repo_fingerprint", "base_rule_bundle_hash")
    @classmethod
    def _check_sha256(cls, v: str) -> str:
        if not _SHA256_RE.fullmatch(v):
            raise ValueError("fingerprint/hash must be a 64-character lowercase hex SHA-256")
        return v

    @model_validator(mode="after")
    def _check_limits(self) -> RuleOverlay:
        total = self.total_rules
        if total > MAX_OVERLAY_TOTAL_RULES:
            raise ValueError(
                f"Total overlay rules ({total}) exceeds hard cap ({MAX_OVERLAY_TOTAL_RULES})"
            )
        encoded = json.dumps(self.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)
        if len(encoded.encode("utf-8")) > MAX_OVERLAY_BYTES:
            raise ValueError(f"Serialized rule overlay exceeds {MAX_OVERLAY_BYTES} bytes")
        return self

    @property
    def total_rules(self) -> int:
        return len(self.sources) + len(self.sinks) + len(self.sanitizers) + len(self.entrypoints)

    def is_empty(self) -> bool:
        return self.total_rules == 0


class RuleOverlaySummary(BaseModel):
    """Redacted summary metadata for terminal/reporting disclosure."""

    model_config = _STRICT_MODEL_CONFIG

    status: RuleOverlayStatus
    language: OverlayLanguage | None = None
    sources_count: int = Field(default=0, ge=0)
    sinks_count: int = Field(default=0, ge=0)
    sanitizers_count: int = Field(default=0, ge=0)
    entrypoints_count: int = Field(default=0, ge=0)
    skipped_entrypoints_count: int = Field(default=0, ge=0)
    cache_hit: bool = False
    fallback_reason: str | None = Field(default=None, max_length=300)
    overlay_hash: str | None = None
    effective_rule_bundle_hash: str | None = None
    model_used: str | None = Field(default=None, max_length=200)


def serialize_rule_overlay(
    overlay: RuleOverlay,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Redact, re-validate, byte-cap, and fail-closed check a rule_overlay_v1 artifact."""
    redactor = Redactor((), extra_secrets=extra_secrets)
    raw = json.dumps(overlay.model_dump(mode="json"), ensure_ascii=False, indent=2, sort_keys=True)
    cleaned_json = redactor.json_text(raw)
    checked = RuleOverlay.model_validate_json(cleaned_json, strict=True)
    encoded = (
        json.dumps(checked.model_dump(mode="json"), ensure_ascii=False, indent=2, sort_keys=True)
        + "\n"
    )
    if len(encoded.encode("utf-8")) > MAX_OVERLAY_BYTES:
        raise ValueError(f"Serialized rule overlay exceeds {MAX_OVERLAY_BYTES} bytes")
    if contains_unredacted_credential(encoded, extra_secrets):
        raise RedactionError("Unredacted credential detected in serialized rule overlay")
    return encoded
