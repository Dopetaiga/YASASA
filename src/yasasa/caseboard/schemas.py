"""Pure leaf contract for caseboard_v1 artifacts.

Isolation boundary: imports only Python stdlib, pydantic, and yasasa.security so
report readers and isolated import checks never pull in execution-layer modules.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Literal, get_args, get_origin

from annotated_types import MaxLen
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from yasasa.security import REDACTED_TOKEN, RedactionError, Redactor, contains_unredacted_credential

CASEBOARD_SCHEMA_VERSION: Literal["caseboard_v1"] = "caseboard_v1"
CASEBOARD_FILENAME = "caseboard.json"
REVIEW_QUEUE_FILENAME = "review_queue.md"

MAX_ENTRY_SURFACES = 50
MAX_TRUST_BOUNDARIES = 20
MAX_REVIEWED_HELPERS = 50
MAX_HYPOTHESES = 24
MAX_INITIAL_HYPOTHESES = 5
MAX_PIVOTS_PER_PARENT = 2
MAX_GLOBAL_PIVOTS = 3
MAX_ACTIVE_INVESTIGATIONS = 8
MAX_DIGEST_CHARS = 2_500
MAX_HELPER_SUMMARY_CHARS = 300

Archetype = Literal["web_api", "cli_local", "library_protocol", "agent_mcp", "mixed"]
HypothesisOrigin = Literal["yasa", "sink_radar", "agent_map", "pivot"]
PlannerTier = Literal["critical", "high", "medium"]
HypothesisStatus = Literal[
    "OPEN",
    "IN_PROGRESS",
    "CONFIRMED",
    "NEEDS_REVIEW",
    "DISPROVED",
    "DROPPED_SINGLE_CAP",
    "DROPPED_GLOBAL_BUDGET",
    "DROPPED_DEDUP",
]
HelperVerdict = Literal["safe_sanitizer", "unsafe_bypassable", "neutral", "unknown"]
UnselectedReason = Literal["MERGED", "LOW_RISK", "DUPLICATE", "BELOW_PREFILTER_CUTOFF"]
UnselectedSource = Literal["yasa", "sink_radar", "signal_scorer"]
BudgetProfile = Literal["quota_a", "quota_b"]

_STRICT_MODEL_CONFIG = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class AnchorRef(BaseModel):
    """Source-anchored line reference inside model-accessible repository files."""

    model_config = _STRICT_MODEL_CONFIG

    file_path: str = Field(min_length=1, max_length=260)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    symbol: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def _check_range(self) -> AnchorRef:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class EntrySurface(BaseModel):
    """Discovered untrusted entrypoint surface from Stage 2 MAP."""

    model_config = _STRICT_MODEL_CONFIG

    id: str = Field(min_length=1, max_length=64)
    file_path: str = Field(min_length=1, max_length=260)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    kind: str = Field(min_length=1, max_length=64)
    auth_note: str = Field(default="", max_length=200)

    @model_validator(mode="after")
    def _check_range(self) -> EntrySurface:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class TrustBoundary(BaseModel):
    """Discovered trust boundary from Stage 2 MAP."""

    model_config = _STRICT_MODEL_CONFIG

    id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    untrusted_source: str = Field(min_length=1, max_length=200)
    privileged_sink: str = Field(min_length=1, max_length=200)
    evidence_anchor: AnchorRef | None = None


class HelperNote(BaseModel):
    """Shared cognitive note about a repository helper/sanitizer function."""

    model_config = _STRICT_MODEL_CONFIG

    file_path: str = Field(min_length=1, max_length=260)
    symbol: str = Field(min_length=1, max_length=128)
    verdict: HelperVerdict
    summary: str = Field(min_length=1, max_length=MAX_HELPER_SUMMARY_CHARS)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    last_referenced_seq: int = Field(ge=0)

    @model_validator(mode="after")
    def _check_range(self) -> HelperNote:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class HypothesisRecord(BaseModel):
    """One hypothesis record tracked on the shared Caseboard (active or DROPPED_*)."""

    model_config = _STRICT_MODEL_CONFIG

    id: str = Field(pattern=r"^[0-9a-f]{16}$")
    parent_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    depth: Literal[0, 1] = 0
    title: str = Field(min_length=1, max_length=160)
    vuln_class: str = Field(min_length=1, max_length=64)
    origin: HypothesisOrigin
    planner_tier: PlannerTier
    priority: int = Field(ge=1, le=100)
    status: HypothesisStatus
    drop_reason: str | None = Field(default=None, max_length=200)
    attacker_premise: str = Field(min_length=1, max_length=400)
    expected_failure: str = Field(min_length=1, max_length=400)
    seed_files: list[str] = Field(min_length=1)
    seed_anchors: list[AnchorRef] = Field(min_length=1)
    dedup_file: str = Field(min_length=1, max_length=260)
    dedup_symbol: str | None = Field(default=None, max_length=128)
    dedup_line_bucket: int = Field(ge=0)
    steps_used: int = Field(default=0, ge=0)
    tokens_used: int = Field(default=0, ge=0)
    llm_calls_used: int = Field(default=0, ge=0)
    verdict_summary: str | None = Field(default=None, max_length=600)
    verified_citations: list[AnchorRef] = Field(default_factory=list)

    @field_validator("seed_files")
    @classmethod
    def _check_seed_files(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item.strip()]
        if not cleaned:
            raise ValueError("seed_files must contain at least one non-empty path")
        return cleaned

    @model_validator(mode="after")
    def _check_depth_parent(self) -> HypothesisRecord:
        if self.depth == 1 and self.parent_id is None:
            raise ValueError("depth=1 pivot hypothesis requires parent_id")
        if self.depth == 0 and self.parent_id is not None:
            raise ValueError("depth=0 hypothesis must not specify parent_id")
        return self


class UnselectedSignal(BaseModel):
    """Attribution record for signals not admitted into the initial investigation queue."""

    model_config = _STRICT_MODEL_CONFIG

    source: UnselectedSource
    file_path: str = Field(min_length=1, max_length=260)
    line_start: int = Field(ge=1)
    vuln_class: str = Field(min_length=1, max_length=64)
    reason: UnselectedReason
    merged_into_hypothesis_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")


class CaseboardReport(BaseModel):
    """Top-level caseboard_v1 artifact contract persisted to caseboard.json."""

    model_config = _STRICT_MODEL_CONFIG

    schema_version: Literal["caseboard_v1"] = CASEBOARD_SCHEMA_VERSION
    run_id: str = Field(min_length=1, max_length=64)
    repo_archetype: Archetype = "mixed"
    map_fallback_reason: str | None = Field(default=None, max_length=300)
    budget_profile: BudgetProfile = "quota_a"
    early_stopped: bool = False
    early_stop_reason: str | None = Field(default=None, max_length=200)
    entry_surfaces: list[EntrySurface] = Field(default_factory=list, max_length=MAX_ENTRY_SURFACES)
    trust_boundaries: list[TrustBoundary] = Field(
        default_factory=list, max_length=MAX_TRUST_BOUNDARIES
    )
    reviewed_helpers: list[HelperNote] = Field(
        default_factory=list, max_length=MAX_REVIEWED_HELPERS
    )
    hypotheses: list[HypothesisRecord] = Field(default_factory=list, max_length=MAX_HYPOTHESES)
    unselected_signals: list[UnselectedSignal] = Field(default_factory=list)


def _strip_partial_redacted_tail(text: str) -> str:
    """Drop a trailing partial `[REDAC...` fragment left by hard length slicing."""
    idx = text.rfind("[")
    if idx == -1:
        return text
    tail = text[idx:]
    if len(tail) < len(REDACTED_TOKEN) and REDACTED_TOKEN.startswith(tail):
        return text[:idx]
    return text


def clamp_redacted_text(value: str, max_length: int) -> str:
    """Clamp redacted text to max_length without leaving partial `[REDAC...` tokens."""
    if len(value) <= max_length:
        return value
    cut = value[:max_length]
    idx = cut.rfind("[")
    if idx != -1:
        tail = cut[idx:]
        if len(tail) < len(REDACTED_TOKEN) and REDACTED_TOKEN.startswith(tail):
            prefix = cut[:idx]
            if len(prefix) + len(REDACTED_TOKEN) <= max_length:
                return prefix + REDACTED_TOKEN
            return prefix
    return cut


def _extract_max_length(field_info: Any) -> int | None:
    for meta in getattr(field_info, "metadata", ()):
        if isinstance(meta, MaxLen):
            return meta.max_length
    return None


def _unwrap_model_type(annotation: Any) -> type[BaseModel] | None:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return annotation
    origin = get_origin(annotation)
    if origin is list:
        args = get_args(annotation)
        if args:
            return _unwrap_model_type(args[0])
    elif origin is not None:
        for arg in get_args(annotation):
            if arg is type(None):
                continue
            model = _unwrap_model_type(arg)
            if model is not None:
                return model
    return None


def _clamp_model_payload(model_cls: type[BaseModel], data: dict[str, Any]) -> dict[str, Any]:
    out = dict(data)
    for field_name, field_info in model_cls.model_fields.items():
        if field_name not in out or out[field_name] is None:
            continue
        if get_origin(field_info.annotation) is Literal:
            continue
        value = out[field_name]
        max_len = _extract_max_length(field_info)
        if isinstance(value, str) and max_len is not None:
            out[field_name] = clamp_redacted_text(value, max_len)
        elif isinstance(value, dict):
            nested_cls = _unwrap_model_type(field_info.annotation)
            if nested_cls is not None:
                out[field_name] = _clamp_model_payload(nested_cls, value)
        elif isinstance(value, list):
            nested_cls = _unwrap_model_type(field_info.annotation)
            if nested_cls is not None:
                out[field_name] = [
                    _clamp_model_payload(nested_cls, item) if isinstance(item, dict) else item
                    for item in value
                ]
    return out


def sanitize_caseboard_report(
    report: CaseboardReport,
    *,
    extra_secrets: Sequence[str] = (),
) -> CaseboardReport:
    """Redact all string fields of a CaseboardReport Fail-Closed, clamp, and re-validate."""
    redactor = Redactor((), extra_secrets=extra_secrets)
    raw = json.dumps(report.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)
    cleaned_json = redactor.json_text(raw)
    decoded = json.loads(cleaned_json)
    clamped = _clamp_model_payload(CaseboardReport, decoded)
    checked = CaseboardReport.model_validate(clamped, strict=True)
    encoded = json.dumps(checked.model_dump(mode="json"), ensure_ascii=False, sort_keys=True)
    if contains_unredacted_credential(encoded, extra_secrets):
        raise RedactionError("Unredacted credential detected in serialized caseboard")
    return checked


def serialize_caseboard(
    report: CaseboardReport,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Redact, re-validate, fail-closed verify, and format caseboard.json payload."""
    checked = sanitize_caseboard_report(report, extra_secrets=extra_secrets)
    encoded = (
        json.dumps(checked.model_dump(mode="json"), ensure_ascii=False, indent=2, sort_keys=True)
        + "\n"
    )
    if contains_unredacted_credential(encoded, extra_secrets):
        raise RedactionError("Unredacted credential detected in serialized caseboard")
    return encoded
