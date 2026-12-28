"""Tests for AuditReport 1.0 strict scoring, hallucination filtering, and split aggregation."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from yasa_agent.eval.models import CvePairCase
from yasa_agent.eval.scorer import (
    FROZEN_AUDIT_REPORT_VERSIONS,
    ContractVersionError,
    aggregate_split_metrics,
    score_case_pair,
    validate_frozen_audit_report,
)
from yasa_agent.models import (
    AnyAuditReport,
    AuditReport,
    AuditReportV1,
    AuditReportV11,
    AuditVerdict,
    AuditVerdictV1,
    EvidenceCitation,
    NormalizedFinding,
    NormalizedFindingV1,
    RunStatus,
    RunTelemetry,
    ScanDiagnostics,
    TraceHop,
    compute_finding_id,
)


def _case(case_id: str = "c1", split: str = "train") -> CvePairCase:
    return CvePairCase(
        case_id=case_id,
        split=split,  # type: ignore[arg-type]
        cwe_tag="CWE-78:CommandInjection",
        source_kind="local_dir",
        pre_patch_ref="pre",
        post_patch_ref="post",
        target_file="app/helper.py",
        target_lines=(4, 6),
    )


def _audit_report(
    *,
    schema_version: str = "1.0",
    run_status: RunStatus = "COMPLETED",
    findings: list[NormalizedFinding] | None = None,
    verdicts: list[AuditVerdict] | None = None,
    parse_failures: dict[str, str] | None = None,
    budget_tripped: bool = False,
) -> AnyAuditReport:
    common = dict(
        schema_version=schema_version,
        run_id="r1",
        created_at=datetime.now(UTC),
        app_version="0.1.0",
        yasa_version="0.2.30",
        target_repo_name="repo",
        repo_fingerprint="fp",
        config_fingerprint="cfg",
        rule_manifest=None,
        playbook_hashes={},
        run_status=run_status,
        scan_diagnostics=ScanDiagnostics(
            run_status="PARTIAL" if parse_failures else run_status,
            yasa_exit_code=0,
            yasa_version="0.2.30",
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures=parse_failures or {},
            files_scanned=1,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=1,
            mem_limit_env_mb=512,
            timeout_seconds=60,
            timed_out=(run_status == "TIMED_OUT"),
            log_excerpt="",
            warnings=[],
        ),
        slices_summary=[],
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=0,
            llm_calls_limit=10,
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            hallucination_rejected_count=0,
            budget_tripped=budget_tripped,
        ),
    )
    if schema_version in {"1.0", "1.0-draft"}:
        return AuditReportV1(
            **common,  # type: ignore[arg-type]
            findings=[
                NormalizedFindingV1(**f.model_dump(exclude={"sink_rule"})) for f in (findings or [])
            ],
            verdicts=[
                AuditVerdictV1(**v.model_dump(exclude={"investigation_trace"}))
                for v in (verdicts or [])
            ],
        )
    if schema_version in {"1.1", "1.1-draft"}:
        return AuditReportV11(
            **common,
            findings=findings or [],
            verdicts=[v.model_dump() for v in (verdicts or [])],
        )
    return AuditReport(
        **common,  # type: ignore[arg-type]
        audit_mode="agent",
        findings=findings or [],
        verdicts=verdicts or [],
    )


def _finding(line: int = 5, cwe: str = "CWE-78:CommandInjection") -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=compute_finding_id("app/routes.py", "ping", "app/helper.py", line, "os.system"),
        checker_id="taint_flow_python_input",
        rule_name="os.system",
        cwe_tag=cwe,
        entrypoint_file="app/routes.py",
        entrypoint_func="ping",
        entrypoint_attr="HTTP",
        sink_file="app/helper.py",
        sink_line=line,
        hops=[
            TraceHop(
                file_path="app/helper.py",
                start_line=line,
                end_line=line,
                snippet="os.system(cmd)",
                role="SINK",
            )
        ],
    )


def _high_verdict(fid: str, *, hallucination_rejected: bool = False) -> AuditVerdict:
    return AuditVerdict(
        finding_id=fid,
        status="HIGH_CONFIDENCE",
        confidence=0.95,
        falsification_summary="Direct sink.",
        remediation_suggestion="Use subprocess list.",
        model_used="strong-1",
        evidence=[
            EvidenceCitation(
                file_path="app/helper.py",
                start_line=5,
                end_line=5,
                symbol_or_quote="os.system",
                reason="Sink",
                verified=True,
            )
        ],
        checklist=[],
        verification_status="PASSED",
        hallucination_rejected=hallucination_rejected,
    )


@pytest.mark.parametrize("version", ["1.0-draft", "1.1-draft", "1.2-draft"])
def test_rejects_unfrozen_versions(version: str) -> None:
    assert FROZEN_AUDIT_REPORT_VERSIONS == frozenset({"1.0", "1.1", "1.2"})
    report = _audit_report(schema_version=version)
    for raw in (report, report.model_dump(), report.model_dump_json()):
        with pytest.raises(ContractVersionError, match="schema_version"):
            validate_frozen_audit_report(raw)
    outcome = score_case_pair(_case(), pre_report=report, post_report=_audit_report())
    assert outcome.pre_patch_status == "EVAL_ERROR"
    assert outcome.post_patch_status == "TN_PATCHED"


def test_frozen_v11_and_missing_schema_version() -> None:
    frozen_v11 = _audit_report(schema_version="1.1")
    assert type(validate_frozen_audit_report(frozen_v11)) is AuditReportV11
    frozen_v12 = _audit_report(schema_version="1.2")
    assert validate_frozen_audit_report(frozen_v12).schema_version == "1.2"
    assert validate_frozen_audit_report(frozen_v11.model_dump_json()) == frozen_v11

    raw_dict = frozen_v11.model_dump(mode="json")
    raw_dict.pop("schema_version")
    with pytest.raises(ContractVersionError, match="missing required"):
        validate_frozen_audit_report(raw_dict)


def test_scores_tp_tn_hallucination_rejection_timeout_and_budget_skipped() -> None:
    case = _case()
    f = _finding(line=5)

    # 1. Clean TP + TN_PATCHED
    out_ok = score_case_pair(
        case,
        pre_report=_audit_report(findings=[f], verdicts=[_high_verdict(f.finding_id)]),
        post_report=_audit_report(schema_version="1.1", findings=[], verdicts=[]),
    )
    assert out_ok.pre_patch_status == "TP"
    assert out_ok.language == "python"
    assert out_ok.post_patch_status == "TN_PATCHED"

    # 2. Hallucination-rejected HIGH_CONFIDENCE is NOT counted as positive TP!
    out_hal = score_case_pair(
        case,
        pre_report=_audit_report(
            findings=[f], verdicts=[_high_verdict(f.finding_id, hallucination_rejected=True)]
        ),
        post_report=_audit_report(run_status="TIMED_OUT"),
    )
    assert out_hal.pre_patch_status == "FN"
    assert out_hal.post_patch_status == "EVAL_ERROR"  # TIMED_OUT never disguised as TN_PATCHED

    # 3. Budget skipped matching finding -> BUDGET_SKIPPED
    skipped_verdict = AuditVerdict(
        finding_id=f.finding_id,
        status="BUDGET_SKIPPED",
        error_reason="Budget exceeded",
        evidence=[],
        checklist=[],
        verification_status="NOT_APPLICABLE",
    )
    out_skip = score_case_pair(
        case,
        pre_report=_audit_report(
            run_status="PARTIAL", findings=[f], verdicts=[skipped_verdict], budget_tripped=True
        ),
        post_report=_audit_report(findings=[], verdicts=[]),
    )
    assert out_skip.pre_patch_status == "BUDGET_SKIPPED"
    assert out_skip.post_patch_status == "TN_PATCHED"


def test_aggregate_metrics_zero_denominator_and_overall_count_merge() -> None:
    empty = aggregate_split_metrics([])
    assert empty.recall == 0.0
    assert empty.precision == 0.0
    assert empty.post_patch_fp_elimination_rate == 0.0
    assert empty.f1 == 0.0

    f = _finding()
    tp_tn = score_case_pair(
        _case("c1"),
        pre_report=_audit_report(findings=[f], verdicts=[_high_verdict(f.finding_id)]),
        post_report=_audit_report(),
    )
    fn_fp = score_case_pair(
        _case("c2"),
        pre_report=_audit_report(),
        post_report=_audit_report(findings=[f], verdicts=[_high_verdict(f.finding_id)]),
    )
    metrics = aggregate_split_metrics(
        [tp_tn, fn_fp],
        tokens_by_tier={"fast": 100, "strong": 300},
        usage_status="actual",
        cache_hits=1,
        cache_misses=2,
        llm_calls_used=2,
    )
    assert metrics.tp == 1 and metrics.fn == 1
    assert metrics.tn_patched == 1 and metrics.post_patch_fp == 1
    assert metrics.recall == 0.5
    assert metrics.precision == 0.5
    assert metrics.post_patch_fp_elimination_rate == 0.5
    assert metrics.f1 == 0.5
    assert metrics.total_tokens == 400
