"""Public experiment configuration and report contracts."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .models import (
    AnyEvalReport,
    AnyEvolutionReport,
    ArtifactPatch,
    BaselineKind,
    BaselineKindV1,
    BaselineResult,
    BaselineResultV1,
    BenchmarkManifest,
    CaseEvalOutcome,
    CaseEvalOutcomeV1,
    CvePairCase,
    EvalReport,
    EvalReportV1,
    EvalReportV12,
    EvolutionRunReport,
    EvolutionRunReportV11,
    EvolutionStopReason,
    ExperimentRunStatus,
    FailureAttribution,
    FailureCategory,
    GateDecision,
    RoundRecord,
    SplitMetrics,
    SplitName,
    UpstreamEngineLead,
    UsageStatus,
    export_eval_report_json_schema,
    export_eval_report_v1_json_schema,
    export_evolution_report_json_schema,
    parse_eval_report_json,
    parse_evolution_report_json,
)

if TYPE_CHECKING:
    from .config import ExperimentSettings, load_experiment_config

_CONFIG_EXPORTS = frozenset({"ExperimentSettings", "load_experiment_config"})


def __getattr__(name: str) -> Any:
    if name in _CONFIG_EXPORTS:
        from . import config

        return getattr(config, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AnyEvalReport",
    "AnyEvolutionReport",
    "ArtifactPatch",
    "BaselineKind",
    "BaselineKindV1",
    "BaselineResult",
    "BaselineResultV1",
    "BenchmarkManifest",
    "CaseEvalOutcome",
    "CaseEvalOutcomeV1",
    "CvePairCase",
    "EvalReport",
    "EvalReportV1",
    "EvalReportV12",
    "EvolutionRunReport",
    "EvolutionRunReportV11",
    "EvolutionStopReason",
    "ExperimentRunStatus",
    "ExperimentSettings",
    "FailureAttribution",
    "FailureCategory",
    "GateDecision",
    "RoundRecord",
    "SplitMetrics",
    "SplitName",
    "UpstreamEngineLead",
    "UsageStatus",
    "export_eval_report_json_schema",
    "export_eval_report_v1_json_schema",
    "export_evolution_report_json_schema",
    "load_experiment_config",
    "parse_eval_report_json",
    "parse_evolution_report_json",
]
