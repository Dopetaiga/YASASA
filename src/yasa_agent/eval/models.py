"""Versioned contracts for benchmark manifests, measurements and experiment reports."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    Strict,
    StrictBool,
    field_validator,
    model_validator,
)

from ..models import RunStatus
from ..models.contracts import _export_frozen_schema

SplitName = Literal["train", "holdout"]
BaselineKindV1 = Literal[
    "pure_yasa_default", "single_pass_llm", "yasa_agent_round_0", "yasa_agent_round_n"
]
BaselineKind = Literal[BaselineKindV1, "yasa_single_shot", "yasa_agent_locator"]
FailureCategory = Literal[
    "MISSING_SOURCE_SINK", "MISSING_SANITIZER", "PLAYBOOK_MISJUDGMENT", "YASA_ENGINE_GAP"
]
GateDecision = Literal["ACCEPTED", "ROLLED_BACK", "REJECTED_PRECHECK", "NO_CANDIDATE"]
ExperimentRunStatus = RunStatus | Literal["ABORTED_ERROR"]
EvolutionStopReason = Literal[
    "MAX_ROUNDS_REACHED",
    "CONVERGED",
    "BUDGET_EXHAUSTED",
    "DRY_RUN_COMPLETE",
    "CONFIG_ERROR",
    "ABORTED_ERROR",
]
UsageStatus = Literal["actual", "mixed", "estimated", "none"]
_Count = Annotated[NonNegativeInt, Strict()]
_Index = Annotated[PositiveInt, Strict()]
_Ratio = Annotated[float, Field(strict=True, ge=0, le=1)]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)


def _relative_path(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value.strip()
        or not path.parts
        or path.is_absolute()
        or ".." in path.parts
        or "\\" in value
        or "\x00" in value
        or PureWindowsPath(value).drive
    ):
        raise ValueError("Expected a relative POSIX path within the sample")
    return value


_RelativePath = Annotated[str, AfterValidator(_relative_path)]


class CvePairCase(_Record):
    case_id: str
    split: SplitName
    language: Literal["python", "javascript", "typescript", "auto"] = "python"
    cwe_tag: str
    source_kind: Literal["local_dir", "git_commit"]
    repo_url: str | None = None
    pre_patch_ref: str
    post_patch_ref: str
    target_file: _RelativePath
    target_lines: tuple[_Index, _Index]
    include_subdirs: list[_RelativePath] = Field(default_factory=list)
    description: str = ""

    @model_validator(mode="after")
    def check_source(self) -> Self:
        if self.source_kind == "git_commit" and not (self.repo_url or "").strip():
            raise ValueError("git_commit requires repo_url")
        if self.target_lines[0] > self.target_lines[1]:
            raise ValueError("target_lines must be in ascending order")
        return self


class BenchmarkManifest(_Record):
    dataset_name: str
    line_tolerance: _Count = 5
    cases: list[CvePairCase]

    @model_validator(mode="after")
    def check_cases(self) -> Self:
        if len({case.case_id for case in self.cases}) != len(self.cases):
            raise ValueError("case_id must be unique")
        if {case.split for case in self.cases} != {"train", "holdout"}:
            raise ValueError("Both train and holdout must be nonempty")
        return self


class _CaseEvalOutcome(_Record):
    case_id: str
    split: SplitName
    cwe_tag: str
    pre_patch_status: Literal["TP", "FN", "EVAL_ERROR", "BUDGET_SKIPPED"]
    post_patch_status: Literal["TN_PATCHED", "POST_PATCH_FP", "EVAL_ERROR", "BUDGET_SKIPPED"]
    pre_run_status: RunStatus | None
    post_run_status: RunStatus | None
    matched_pre_finding_ids: list[str]
    matched_post_finding_ids: list[str]
    tokens_used: _Count
    cache_hits: _Count
    notes: list[str]


class CaseEvalOutcomeV1(_CaseEvalOutcome):
    model_config = ConfigDict(title="CaseEvalOutcome")


class CaseEvalOutcome(_CaseEvalOutcome):
    language: str | None = None


class _Usage(_Record):
    tokens_by_tier: dict[str, _Count]
    usage_status: UsageStatus
    cache_hits: _Count
    cache_misses: _Count


class SplitMetrics(_Usage):
    total_cases: _Count
    tp: _Count
    fn: _Count
    tn_patched: _Count
    post_patch_fp: _Count
    eval_error_count: _Count
    budget_skipped_count: _Count
    recall: _Ratio
    precision: _Ratio
    post_patch_fp_elimination_rate: _Ratio
    f1: _Ratio
    total_tokens: _Count
    llm_calls_used: _Count


class _BaselineResult[Kind: str, Outcome: _CaseEvalOutcome](_Usage):
    baseline: Kind
    rule_bundle_hash: str | None
    playbook_hashes: dict[str, str]
    train: SplitMetrics
    holdout: SplitMetrics
    overall: SplitMetrics
    case_outcomes: list[Outcome]
    total_tokens: _Count
    llm_calls_used: _Count


class BaselineResultV1(_BaselineResult[BaselineKindV1, CaseEvalOutcomeV1]):
    model_config = ConfigDict(title="BaselineResult")


class BaselineResult(_BaselineResult[BaselineKind, CaseEvalOutcome]):
    pass


class FailureAttribution(_Record):
    case_id: str
    failure_type: Literal["FN", "POST_PATCH_FP"]
    category: FailureCategory
    confidence: _Ratio
    summary: str
    suggested_target_artifact: str | None
    suggested_symbol_or_hint: str | None
    deterministic: StrictBool


class UpstreamEngineLead(_Record):
    lead_id: str
    case_id: str
    cwe_tag: str
    yasa_version: str | None
    gap_type: str
    summary: str
    repro_notes: str


class ArtifactPatch(_Record):
    target_rel_path: str
    patch_kind: Literal["rule_json", "playbook_md"]
    rationale: str
    new_content: str
    unified_diff: str


class RoundRecord(_Usage):
    round_index: _Index
    attributions: list[FailureAttribution]
    candidate_patch: ArtifactPatch | None
    decision: GateDecision | None
    decision_reason: str
    committed: StrictBool | None
    before_rule_hash: str
    after_rule_hash: str | None
    before_playbook_hashes: dict[str, str]
    after_playbook_hashes: dict[str, str] | None
    train_metrics: SplitMetrics | None = None
    holdout_metrics: SplitMetrics | None = None
    tokens_used: _Count
    llm_calls_used: _Count

    @model_validator(mode="after")
    def check_decision(self) -> Self:
        if self.decision != "ACCEPTED" and self.committed is not False:
            raise ValueError("Only ACCEPTED may have a confirmed or uncertain commit")
        if self.decision == "NO_CANDIDATE" and self.candidate_patch is not None:
            raise ValueError("NO_CANDIDATE must have no candidate_patch")
        if self.decision in {"REJECTED_PRECHECK", "NO_CANDIDATE"}:
            if self.train_metrics is not None or self.holdout_metrics is not None:
                raise ValueError("Unevaluated rounds cannot have candidate metrics")
        elif self.decision in {"ACCEPTED", "ROLLED_BACK"}:
            if self.candidate_patch is None:
                raise ValueError("A completed gate requires candidate_patch")
            if self.train_metrics is None or self.holdout_metrics is None:
                raise ValueError("A completed gate requires both candidate metrics")
        if self.committed is True and (
            self.after_rule_hash is None or self.after_playbook_hashes is None
        ):
            raise ValueError("A confirmed commit requires both resulting hashes")
        if self.committed is None and self.candidate_patch is not None:
            if self.candidate_patch.patch_kind == "rule_json" and self.after_rule_hash is not None:
                raise ValueError("An unverified rule commit requires a null after_rule_hash")
            if (
                self.candidate_patch.patch_kind == "playbook_md"
                and self.after_playbook_hashes is not None
            ):
                raise ValueError(
                    "An unverified playbook commit requires null after_playbook_hashes"
                )
        return self


class _ExperimentReport(_Usage):
    schema_version: str
    run_id: str
    created_at: AwareDatetime
    app_version: str
    yasa_version: str | None
    dataset_name: str | None
    dataset_fingerprint: str | None
    config_fingerprint: str | None
    run_status: ExperimentRunStatus
    total_tokens: _Count
    total_llm_calls: _Count
    warnings: list[str]

    @field_validator("created_at")
    @classmethod
    def to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class EvalReportV1(_ExperimentReport):
    model_config = ConfigDict(title="EvalReport")
    schema_version: Literal["1.0", "1.0-draft"] = "1.0"
    baselines: list[BaselineResultV1]


class EvalReport(_ExperimentReport):
    schema_version: Literal["1.1", "1.1-draft"] = "1.1"
    baselines: list[BaselineResult]


class EvalReportV12(_ExperimentReport):
    """Target 1.2 EvalReport contract adding required top-level elapsed_ms."""

    schema_version: Literal["1.2", "1.2-draft"] = "1.2"
    elapsed_ms: _Count
    baselines: list[BaselineResult]


AnyEvalReport = EvalReportV12 | EvalReport | EvalReportV1


def parse_eval_report_json(raw: str | bytes | Mapping[str, Any]) -> AnyEvalReport:
    """Dispatch by explicit version, including drafts, without upgrading historical data."""
    if isinstance(raw, (str, bytes)):
        data = json.loads(raw)
    elif isinstance(raw, Mapping):
        data = dict(raw)
    else:
        raise TypeError(f"Unsupported EvalReport input type: {type(raw).__name__}")
    if not isinstance(data, dict):
        raise ValueError("EvalReport JSON payload must be an object")
    version = data.get("schema_version")
    if version in ("1.0", "1.0-draft"):
        return EvalReportV1.model_validate(data)
    if version in ("1.1", "1.1-draft"):
        return EvalReport.model_validate(data)
    if version in ("1.2", "1.2-draft"):
        return EvalReportV12.model_validate(data)
    raise ValueError("Unsupported EvalReport schema_version")


class _EvolutionRunReport(_ExperimentReport):
    stop_reason: EvolutionStopReason
    dry_run: StrictBool
    initial_baseline: BaselineResultV1 | None = None
    final_baseline: BaselineResultV1 | None = None
    rounds: list[RoundRecord]
    upstream_leads: list[UpstreamEngineLead]

    @model_validator(mode="after")
    def check_run(self) -> Self:
        if (
            self.run_status in {"CONFIG_ERROR", "ABORTED_ERROR"}
            and self.stop_reason != self.run_status
        ):
            raise ValueError("The stop_reason must match the run_status")
        if self.initial_baseline is None:
            if self.rounds or self.final_baseline is not None or self.run_status == "COMPLETED":
                raise ValueError("A started evolution requires an initial_baseline")
            return self

        for index, record in enumerate(self.rounds):
            if self.dry_run and record.committed is not False:
                raise ValueError("A dry_run cannot commit")
            if record.decision == "ACCEPTED" and not self.dry_run and not record.committed:
                if self.run_status != "ABORTED_ERROR" or index != len(self.rounds) - 1:
                    raise ValueError("Commit failure must end the run with ABORTED_ERROR")
                if record.committed is None:
                    if self.final_baseline is not None:
                        raise ValueError("Unverified commit requires a null final_baseline")
                    return self

        if self.final_baseline is None:
            raise ValueError("A verified run requires a final_baseline")
        if not any(record.committed for record in self.rounds):
            if self.final_baseline != self.initial_baseline:
                raise ValueError("Without commits the initial_baseline must remain effective")
        return self


class EvolutionRunReport(_EvolutionRunReport):
    model_config = ConfigDict(title="EvolutionRunReport")
    schema_version: Literal["1.0", "1.0-draft"] = "1.0"


class EvolutionRunReportV11(_EvolutionRunReport):
    """Target 1.1 EvolutionRunReport contract adding required top-level elapsed_ms."""

    schema_version: Literal["1.1", "1.1-draft"] = "1.1"
    elapsed_ms: _Count


AnyEvolutionReport = EvolutionRunReportV11 | EvolutionRunReport


def parse_evolution_report_json(raw: str | bytes | Mapping[str, Any]) -> AnyEvolutionReport:
    """Dispatch EvolutionRunReport by explicit version without upgrading historical data."""
    if isinstance(raw, (str, bytes)):
        data = json.loads(raw)
    elif isinstance(raw, Mapping):
        data = dict(raw)
    else:
        raise TypeError(f"Unsupported EvolutionRunReport input type: {type(raw).__name__}")
    if not isinstance(data, dict):
        raise ValueError("EvolutionRunReport JSON payload must be an object")
    version = data.get("schema_version")
    if version in ("1.0", "1.0-draft"):
        return EvolutionRunReport.model_validate(data)
    if version in ("1.1", "1.1-draft"):
        return EvolutionRunReportV11.model_validate(data)
    raise ValueError("Unsupported EvolutionRunReport schema_version")


def export_eval_report_v1_json_schema() -> dict[str, Any]:
    return _export_frozen_schema(EvalReportV1)


def export_eval_report_json_schema() -> dict[str, Any]:
    return EvalReport.model_json_schema()


def export_evolution_report_json_schema() -> dict[str, Any]:
    return _export_frozen_schema(EvolutionRunReport)
