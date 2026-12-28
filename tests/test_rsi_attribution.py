"""Tests for Holdout leakage guard, 4-way failure attribution, and UpstreamEngineLead dedup."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from yasa_agent.artifacts import DEFAULT_RULE_RELATIVE_PATH, load_rule_bundle
from yasa_agent.config import Endpoint, Settings
from yasa_agent.eval.baselines import CaseReports, UsageSlice
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import CaseEvalOutcome, CvePairCase
from yasa_agent.gateway import TieredModelGateway
from yasa_agent.models import (
    AuditReport,
    AuditVerdict,
    NormalizedFinding,
    RunStatus,
    RunTelemetry,
    ScanDiagnostics,
    TraceHop,
    compute_finding_id,
)
from yasa_agent.rsi.attribution import (
    HoldoutLeakageError,
    attribute_train_failures,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
OFFLINE_MANIFEST = REPO_ROOT / "benchmarks" / "offline_mvp_pairs" / "manifest.yaml"


def _empty_usage() -> UsageSlice:
    return UsageSlice(
        tokens_by_tier={"fast": 0, "strong": 0},
        total_tokens=0,
        llm_calls_used=0,
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
    )


def _make_report(
    *,
    run_status: RunStatus = "COMPLETED",
    findings: list[NormalizedFinding] | None = None,
    verdicts: list[AuditVerdict] | None = None,
    parse_failures: dict[str, str] | None = None,
) -> AuditReport:
    return AuditReport(
        run_id="r1",
        created_at=datetime.now(UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-inner-dev",
        target_repo_name="sample",
        repo_fingerprint="fp",
        config_fingerprint="cfg",
        rule_manifest=None,
        playbook_hashes={},
        run_status=run_status,
        scan_diagnostics=ScanDiagnostics(
            run_status="PARTIAL" if parse_failures else run_status,
            yasa_exit_code=0,
            yasa_version="0.2.30-inner-dev",
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures=parse_failures or {},
            files_scanned=1,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=0,
            mem_limit_env_mb=512,
            timeout_seconds=60,
            timed_out=(run_status == "TIMED_OUT"),
            log_excerpt="",
            warnings=[],
        ),
        findings=findings or [],
        slices_summary=[],
        verdicts=verdicts or [],
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=0,
            llm_calls_limit=10,
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )


def test_holdout_and_forged_split_rejected_before_any_processing() -> None:
    bench = load_benchmark_manifest(OFFLINE_MANIFEST)
    holdout_case = bench.holdout_cases[0]
    forged_case = holdout_case.model_copy(update={"split": "train"})

    outcome = CaseEvalOutcome(
        case_id=holdout_case.case_id,
        split="holdout",
        cwe_tag=holdout_case.cwe_tag,
        pre_patch_status="FN",
        post_patch_status="TN_PATCHED",
        pre_run_status="COMPLETED",
        post_run_status="COMPLETED",
        matched_pre_finding_ids=[],
        matched_post_finding_ids=[],
        tokens_used=0,
        cache_hits=0,
        notes=[],
    )

    with pytest.raises(HoldoutLeakageError):
        attribute_train_failures(
            bench,
            {
                holdout_case.case_id: CaseReports(
                    case=holdout_case,
                    pre_report=_make_report(),
                    post_report=_make_report(),
                    outcome=outcome,
                    usage=_empty_usage(),
                )
            },
        )

    # Forged split="train" on a manifest holdout case MUST still be blocked!
    with pytest.raises(HoldoutLeakageError):
        attribute_train_failures(
            bench,
            {
                forged_case.case_id: CaseReports(
                    case=forged_case,
                    pre_report=_make_report(),
                    post_report=_make_report(),
                    outcome=outcome.model_copy(update={"split": "train"}),
                    usage=_empty_usage(),
                )
            },
        )


def test_deterministic_four_way_attribution_and_engine_leads() -> None:
    bench = load_benchmark_manifest(OFFLINE_MANIFEST)
    rules = load_rule_bundle([DEFAULT_RULE_RELATIVE_PATH], base_dir=REPO_ROOT).merged_rules
    by_id: dict[str, CvePairCase] = {c.case_id: c for c in bench.train_cases}

    # 1. MISSING_SOURCE_SINK on train-cwe78-custom-wrapper (shell_exec_tool not in default rules)
    c_sink = by_id["train-cwe78-custom-wrapper"]
    cr_sink = CaseReports(
        case=c_sink,
        pre_report=_make_report(),
        post_report=_make_report(),
        outcome=CaseEvalOutcome(
            case_id=c_sink.case_id,
            split="train",
            cwe_tag=c_sink.cwe_tag,
            pre_patch_status="FN",
            post_patch_status="TN_PATCHED",
            pre_run_status="COMPLETED",
            post_run_status="COMPLETED",
            matched_pre_finding_ids=[],
            matched_post_finding_ids=[],
            tokens_used=0,
            cache_hits=0,
            notes=[],
        ),
        usage=_empty_usage(),
    )

    # 2. PLAYBOOK_MISJUDGMENT on train-cwe78-os-system (YASA found it, Critic marked FALSE_POSITIVE)
    c_pb = by_id["train-cwe78-os-system"]
    fid = compute_finding_id("app/routes.py", "ping", "app/helper.py", 5, "os.system")
    matched = NormalizedFinding(
        finding_id=fid,
        checker_id="taint_flow_python_input",
        rule_name="os.system",
        cwe_tag="CWE-78:CommandInjection",
        entrypoint_file="app/routes.py",
        entrypoint_func="ping",
        entrypoint_attr="HTTP",
        sink_file="app/helper.py",
        sink_line=5,
        hops=[
            TraceHop(
                file_path="app/helper.py",
                start_line=5,
                end_line=5,
                snippet="os.system(cmd)",
                role="SINK",
            )
        ],
    )
    fp_verdict = AuditVerdict(
        finding_id=fid,
        status="FALSE_POSITIVE",
        confidence=0.8,
        falsification_summary="Wrongly dismissed.",
        remediation_suggestion=None,
        model_used="strong-1",
        evidence=[],
        checklist=[],
        verification_status="PASSED",
    )
    cr_pb = CaseReports(
        case=c_pb,
        pre_report=_make_report(findings=[matched], verdicts=[fp_verdict]),
        post_report=_make_report(),
        outcome=CaseEvalOutcome(
            case_id=c_pb.case_id,
            split="train",
            cwe_tag=c_pb.cwe_tag,
            pre_patch_status="FN",
            post_patch_status="TN_PATCHED",
            pre_run_status="COMPLETED",
            post_run_status="COMPLETED",
            matched_pre_finding_ids=[],
            matched_post_finding_ids=[],
            tokens_used=0,
            cache_hits=0,
            notes=[],
        ),
        usage=_empty_usage(),
    )

    # 3. Parse failure on train-engine-parse-gap -> UpstreamEngineLead only, NO patch attribution
    c_gap = by_id["train-engine-parse-gap"]
    cr_gap = CaseReports(
        case=c_gap,
        pre_report=_make_report(
            run_status="PARTIAL",
            parse_failures={"app/legacy_except.py": "unexpected token ','"},
        ),
        post_report=_make_report(),
        outcome=CaseEvalOutcome(
            case_id=c_gap.case_id,
            split="train",
            cwe_tag=c_gap.cwe_tag,
            pre_patch_status="EVAL_ERROR",
            post_patch_status="TN_PATCHED",
            pre_run_status="PARTIAL",
            post_run_status="COMPLETED",
            matched_pre_finding_ids=[],
            matched_post_finding_ids=[],
            tokens_used=0,
            cache_hits=0,
            notes=[],
        ),
        usage=_empty_usage(),
    )

    res = attribute_train_failures(
        bench,
        {
            c_sink.case_id: cr_sink,
            c_pb.case_id: cr_pb,
            c_gap.case_id: cr_gap,
        },
        merged_rules=rules,
    )

    attrs = {a.case_id: a for a in res.attributions}
    assert attrs["train-cwe78-custom-wrapper"].category == "MISSING_SOURCE_SINK"
    assert attrs["train-cwe78-custom-wrapper"].suggested_symbol_or_hint == "shell_exec_tool"
    assert attrs["train-cwe78-os-system"].category == "PLAYBOOK_MISJUDGMENT"
    assert "train-engine-parse-gap" not in attrs  # EVAL_ERROR never fabricated as FN patch
    assert len(res.upstream_leads) == 1
    assert res.upstream_leads[0].case_id == "train-engine-parse-gap"
    assert res.upstream_leads[0].gap_type == "uast4py_parse_failure"


def test_llm_assisted_attribution_rejects_fabricated_symbol(tmp_path: Path) -> None:
    bench = load_benchmark_manifest(OFFLINE_MANIFEST)
    rules = load_rule_bundle([DEFAULT_RULE_RELATIVE_PATH], base_dir=REPO_ROOT).merged_rules
    # train-cwe78-os-system already has os.system in known_sinks -> falls through to LLM assist
    c_os = next(c for c in bench.train_cases if c.case_id == "train-cwe78-os-system")

    def mock_handler(_req: httpx.Request) -> httpx.Response:
        payload = {
            "category": "MISSING_SOURCE_SINK",
            "confidence": 0.9,
            "summary": "Hallucinated wrapper",
            "suggested_symbol": "completely_fake_symbol_xyz",
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="strong-1")],
        cache_path=tmp_path / "c.db",
    )
    with TieredModelGateway(
        settings, transport=httpx.MockTransport(mock_handler), sleep=lambda _: None
    ) as gw:
        res = attribute_train_failures(
            bench,
            {
                c_os.case_id: CaseReports(
                    case=c_os,
                    pre_report=_make_report(),
                    post_report=_make_report(),
                    outcome=CaseEvalOutcome(
                        case_id=c_os.case_id,
                        split="train",
                        cwe_tag=c_os.cwe_tag,
                        pre_patch_status="FN",
                        post_patch_status="TN_PATCHED",
                        pre_run_status="COMPLETED",
                        post_run_status="COMPLETED",
                        matched_pre_finding_ids=[],
                        matched_post_finding_ids=[],
                        tokens_used=0,
                        cache_hits=0,
                        notes=[],
                    ),
                    usage=_empty_usage(),
                )
            },
            merged_rules=rules,
            gateway=gw,
        )

    # Fabricated symbol was rejected -> safely downgraded to YASA_ENGINE_GAP instead of bad rule!
    assert res.attributions[0].category == "YASA_ENGINE_GAP"
    assert res.attributions[0].suggested_target_artifact is None
    assert len(res.upstream_leads) == 1
