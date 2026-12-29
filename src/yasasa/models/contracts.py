"""Versioned audit contracts for 1.0, 1.1 and 1.2 reports."""

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.json_schema import GenerateJsonSchema

RunStatus = Literal[
    "COMPLETED", "PARTIAL", "TIMED_OUT", "ENGINE_ERROR", "INVALID_OUTPUT", "CONFIG_ERROR"
]
VerdictStatus = Literal[
    "HIGH_CONFIDENCE", "FALSE_POSITIVE", "NEEDS_REVIEW_UNVERIFIED", "BUDGET_SKIPPED", "LLM_ERROR"
]
AuditMode = Literal["single_shot", "agent"]
ToolNameV11 = Literal[
    "read_file_lines",
    "read_symbol_definition",
    "find_references",
    "list_repo_files",
    "submit_verdict",
]
ToolName = Literal[ToolNameV11, "search_code", "locate_code_context"]

Line = Annotated[int, Field(strict=True, ge=1)]
NonBlank = Annotated[str, Field(pattern=r"\S")]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)


class RuleManifest(_Record):
    rule_files: list[str]
    rule_bundle_hash: str


class _LineRange(_Record):
    file_path: str
    start_line: Line
    end_line: Line

    @model_validator(mode="after")
    def check_range(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self


class TraceHop(_LineRange):
    snippet: str
    role: str


def parse_line_range_tuple(raw: str | tuple[int, int] | None) -> tuple[int, int] | None:
    """Normalize one-based trace ranges, discarding invalid internal metadata."""
    if isinstance(raw, str):
        match = re.fullmatch(r"L?([0-9]+)\s*-\s*L?([0-9]+)", raw.strip())
        if not match:
            return None
        try:
            start, end = int(match[1]), int(match[2])
        except ValueError:
            return None
    elif isinstance(raw, tuple) and len(raw) == 2:
        start, end = raw
    else:
        return None
    if type(start) is not int or type(end) is not int or not 1 <= start <= end:
        return None
    return start, end


class _ToolTraceStep[Name: str](_Record):
    step_index: PositiveInt
    tool_name: Name
    target_path: str | None = Field(default=None, max_length=260)
    line_range: tuple[Line, Line] | None = None
    symbol: str | None = Field(default=None, max_length=128)
    ok: bool
    status_code: NonBlank = Field(max_length=64)
    item_count: NonNegativeInt = 0
    truncated: bool = False
    duplicate_suppressed: bool = False
    elapsed_ms: NonNegativeInt

    @model_validator(mode="after")
    def check_line_range(self) -> Self:
        if self.line_range is not None and self.line_range[1] < self.line_range[0]:
            raise ValueError("line_range end must be >= start")
        return self


class ToolTraceStepV11(_ToolTraceStep[ToolNameV11]):
    """Metadata-only record of one bounded read-only tool invocation (never raw source text)."""

    model_config = ConfigDict(title="ToolTraceStep")


class ToolTraceStep(_ToolTraceStep[ToolName]):
    """Metadata-only record of one bounded read-only tool invocation (never raw source text)."""

    @field_validator("line_range", mode="before")
    @classmethod
    def normalize_trace_range(cls, value: Any, info: ValidationInfo) -> Any:
        if info.mode == "json" and isinstance(value, list) and len(value) == 2:
            return tuple(value)
        # Only the internal trace adapter uses text. The wire format requires a pair.
        if isinstance(value, str) and info.mode == "python" and info.context != "report":
            parsed = parse_line_range_tuple(value)
            if parsed is None:
                raise ValueError("Invalid trace line range")
            return parsed
        return value


class NormalizedFindingV1(_Record):
    model_config = ConfigDict(revalidate_instances="subclass-instances")

    finding_id: str
    checker_id: str
    rule_name: str
    cwe_tag: str
    entrypoint_file: str
    entrypoint_func: str
    entrypoint_attr: str
    sink_file: str
    sink_line: Line
    duplicate_count: PositiveInt = 1
    hops: list[TraceHop]


class NormalizedFinding(NormalizedFindingV1):
    sink_rule: str | None = None


class SliceSummary(_Record):
    finding_id: str
    files_included: list[str]
    char_count: int = Field(ge=0, le=12_000)
    estimated_tokens: NonNegativeInt
    truncated: bool
    compression_ratio: float = Field(ge=0)
    fallback_mode: Literal["ast", "line_window"]
    notes: list[str]


class ContextSlice(SliceSummary):
    snippet_blocks: list[str]


class EvidenceCitation(_LineRange):
    symbol_or_quote: str
    reason: str
    verified: bool = False


class ChecklistItem(_Record):
    question: str
    file_path: str
    line: Line
    expected_if_vulnerable: Literal["YES", "NO"]


class AuditVerdictV1(_Record):
    model_config = ConfigDict(revalidate_instances="subclass-instances")

    finding_id: str
    status: VerdictStatus
    confidence: float | None = None
    falsification_summary: NonBlank | None = None
    remediation_suggestion: NonBlank | None = None
    model_used: NonBlank | None = None
    error_reason: NonBlank | None = None
    evidence: list[EvidenceCitation]
    checklist: list[ChecklistItem]
    verification_status: Literal["PASSED", "FAILED", "NOT_APPLICABLE"]
    hallucination_rejected: bool = False
    cache_hit: bool = False

    @model_validator(mode="after")
    def check_status(self) -> Self:
        if self.status in {"BUDGET_SKIPPED", "LLM_ERROR"} and self.error_reason is None:
            raise ValueError(f"{self.status} requires error_reason")
        if self.status == "HIGH_CONFIDENCE":
            for field in (
                "confidence",
                "falsification_summary",
                "remediation_suggestion",
                "model_used",
            ):
                if getattr(self, field) is None:
                    raise ValueError(f"HIGH_CONFIDENCE requires {field}")
            if self.verification_status != "PASSED":
                raise ValueError("HIGH_CONFIDENCE requires verification_status PASSED")
        return self


class AuditVerdictV11(AuditVerdictV1):
    model_config = ConfigDict(title="AuditVerdict")
    investigation_trace: list[ToolTraceStepV11] = Field(default_factory=list)


class AuditVerdict(AuditVerdictV1):
    investigation_trace: list[ToolTraceStep] = Field(default_factory=list)


class ScanDiagnostics(_Record):
    run_status: RunStatus
    yasa_exit_code: int | None
    yasa_version: str | None
    excluded_dirs: list[str]
    skipped_symlinks: dict[str, str]
    parse_failures: dict[str, str]
    files_scanned: NonNegativeInt | None
    entrypoints_count: NonNegativeInt | None
    sources_count: NonNegativeInt | None
    sinks_count: NonNegativeInt | None
    mem_limit_env_mb: PositiveInt
    timeout_seconds: PositiveInt
    timed_out: bool
    log_excerpt: str
    warnings: list[str]


class RunTelemetry(_Record):
    stage_timings_ms: dict[str, NonNegativeInt]
    llm_calls_used: NonNegativeInt
    llm_calls_limit: NonNegativeInt
    tokens_by_tier: dict[str, NonNegativeInt]
    usage_status: Literal["actual", "mixed", "estimated", "none"]
    cache_hits: NonNegativeInt
    cache_misses: NonNegativeInt
    hallucination_rejected_count: NonNegativeInt
    budget_tripped: bool


class AuditReportV1(_Record):
    """Historical 1.0 AuditReport contract preserved without mislabeling audit_mode."""

    schema_version: Literal["1.0-draft", "1.0"] = "1.0"
    run_id: str
    created_at: AwareDatetime
    app_version: str
    yasa_version: str | None
    target_repo_name: str
    repo_fingerprint: str | None
    config_fingerprint: str
    rule_manifest: RuleManifest | None
    playbook_hashes: dict[str, str]
    run_status: RunStatus
    scan_diagnostics: ScanDiagnostics
    findings: list[NormalizedFindingV1]
    slices_summary: list[SliceSummary]
    verdicts: list[AuditVerdictV1]
    telemetry: RunTelemetry

    @field_validator("created_at")
    @classmethod
    def to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def check_version(self) -> Self:
        if self.yasa_version != self.scan_diagnostics.yasa_version:
            raise ValueError("yasa_version must match scan_diagnostics.yasa_version")
        return self


class _AuditReport[Verdict: AuditVerdictV1](_Record):
    schema_version: str
    audit_mode: AuditMode = "agent"
    run_id: str
    created_at: AwareDatetime
    app_version: str
    yasa_version: str | None
    target_repo_name: str
    repo_fingerprint: str | None
    config_fingerprint: str
    rule_manifest: RuleManifest | None
    playbook_hashes: dict[str, str]
    run_status: RunStatus
    scan_diagnostics: ScanDiagnostics
    findings: list[NormalizedFinding]
    slices_summary: list[SliceSummary]
    verdicts: list[Verdict]
    telemetry: RunTelemetry

    @field_validator("created_at")
    @classmethod
    def to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def check_version(self) -> Self:
        if self.yasa_version != self.scan_diagnostics.yasa_version:
            raise ValueError("yasa_version must match scan_diagnostics.yasa_version")
        return self


class AuditReportV11(_AuditReport[AuditVerdictV11]):
    """Current 1.1 AuditReport contract with audit_mode, sink_rule, and investigation_trace."""

    model_config = ConfigDict(title="AuditReport")
    schema_version: Literal["1.1", "1.1-draft"] = "1.1"


class AuditReport(_AuditReport[AuditVerdict]):
    """Frozen AuditReport 1.2 with expanded investigation trace tools."""

    schema_version: Literal["1.2", "1.2-draft"] = "1.2"


class AuditReportV13(_AuditReport[AuditVerdict]):
    """Target 1.3 AuditReport contract adding required top-level elapsed_ms."""

    schema_version: Literal["1.3", "1.3-draft"] = "1.3"
    elapsed_ms: Annotated[int, Field(strict=True, ge=0)]


AnyAuditReport = AuditReportV13 | AuditReport | AuditReportV11 | AuditReportV1


def parse_audit_report_json(raw: str | bytes | Mapping[str, Any]) -> AnyAuditReport:
    """Require an explicit version before validating the corresponding nested contract."""
    if isinstance(raw, (str, bytes)):
        data = json.loads(raw)
    elif isinstance(raw, Mapping):
        data = dict(raw)
    else:
        raise TypeError(f"Unsupported AuditReport input type: {type(raw).__name__}")
    if not isinstance(data, dict):
        raise ValueError("AuditReport JSON payload must be an object")
    version = data.get("schema_version")
    if version in ("1.0", "1.0-draft"):
        return AuditReportV1.model_validate(data)
    if version in ("1.1", "1.1-draft"):
        return AuditReportV11.model_validate(data)
    if version in ("1.2", "1.2-draft"):
        return AuditReport.model_validate(data, context="report")
    if version in ("1.3", "1.3-draft"):
        return AuditReportV13.model_validate(data, context="report")
    raise ValueError("Unsupported AuditReport schema_version")


class _FrozenSchema(GenerateJsonSchema):
    """Keep original definition names and references in single-version exports."""

    def normalize_name(self, name: str) -> str:
        return super().normalize_name(re.sub(r"V(?:1|11)$", "", name))


def _export_frozen_schema(model: type[BaseModel]) -> dict[str, Any]:
    schema = model.model_json_schema(schema_generator=_FrozenSchema)
    # The frozen schemas list the draft literal first.
    schema["properties"]["schema_version"]["enum"].sort(reverse=True)
    return schema


def export_audit_report_v11_json_schema() -> dict[str, Any]:
    return _export_frozen_schema(AuditReportV11)


def export_audit_report_json_schema() -> dict[str, Any]:
    return AuditReport.model_json_schema()
