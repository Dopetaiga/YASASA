"""Tests for feedback.json contract, report independence, and stats (Task 3.1 / 3.4)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from yasa_agent.eval import EvalReport, EvolutionRunReport
from yasa_agent.eval.models import BaselineResult, BaselineResultV1, SplitMetrics
from yasa_agent.eval.reporting import write_eval_reports, write_evolution_reports
from yasa_agent.models import (
    AuditReport,
    AuditVerdict,
    ChecklistItem,
    EvidenceCitation,
    NormalizedFinding,
    RunTelemetry,
    ScanDiagnostics,
    compute_finding_id,
)
from yasa_agent.outcomes import (
    FEEDBACK_MAX_BYTES,
    REPORT_MAX_BYTES,
    FeedbackRecord,
    OutcomeInvalidFeedbackError,
    OutcomeStatsIncompleteError,
    format_outcome_stats,
    parse_feedback_json,
    save_feedback,
    summarize_outcomes,
)
from yasa_agent.report import package_disclosure_bundle, write_reports

REPO_ROOT = Path(__file__).resolve().parent.parent


def _audit_report(
    run_id: str = "0123456789abcdef",
    *,
    run_status: str = "COMPLETED",
    tokens_by_tier: dict[str, int] | None = None,
    llm_calls_used: int = 2,
    usage_status: str = "actual",
    verdict_count: int = 1,
) -> AuditReport:
    findings = []
    verdicts = []
    for i in range(verdict_count):
        fid = compute_finding_id("app/a.py", f"fn{i}", "app/b.py", i + 1, "CWE-78")
        findings.append(
            NormalizedFinding(
                finding_id=fid,
                checker_id="taint_flow_python_input",
                rule_name="r",
                cwe_tag="CWE-78:CommandInjection",
                entrypoint_file="app/a.py",
                entrypoint_func=f"fn{i}",
                entrypoint_attr="HTTP",
                sink_file="app/b.py",
                sink_line=i + 1,
                hops=[],
            )
        )
        verdicts.append(
            AuditVerdict(
                finding_id=fid,
                status="HIGH_CONFIDENCE",
                confidence=0.95,
                falsification_summary="Direct sink.",
                remediation_suggestion="Use allowlist.",
                model_used="mock-strong",
                evidence=[
                    EvidenceCitation(
                        file_path="app/b.py",
                        start_line=i + 1,
                        end_line=i + 1,
                        symbol_or_quote="os.system",
                        reason="Sink",
                        verified=True,
                    )
                ],
                checklist=[
                    ChecklistItem(
                        question="Reachable?",
                        file_path="app/a.py",
                        line=1,
                        expected_if_vulnerable="YES",
                    )
                ],
                verification_status="PASSED",
                hallucination_rejected=False,
            )
        )
    return AuditReport(
        schema_version="1.2",
        audit_mode="agent",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        target_repo_name="repo",
        repo_fingerprint="rfp",
        config_fingerprint="cfp",
        rule_manifest=None,
        playbook_hashes={},
        run_status=run_status,  # type: ignore[arg-type]
        scan_diagnostics=ScanDiagnostics(
            run_status=run_status,  # type: ignore[arg-type]
            yasa_exit_code=0,
            yasa_version="0.2.30-sim",
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures={},
            files_scanned=1,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=1,
            mem_limit_env_mb=512,
            timeout_seconds=60,
            timed_out=False,
            log_excerpt="",
            warnings=[],
        ),
        findings=findings,
        slices_summary=[],
        verdicts=verdicts,
        telemetry=RunTelemetry(
            stage_timings_ms={"SCAN": 10},
            llm_calls_used=llm_calls_used,
            llm_calls_limit=20,
            tokens_by_tier=tokens_by_tier
            if tokens_by_tier is not None
            else {"fast": 300, "strong": 700},
            usage_status=usage_status,  # type: ignore[arg-type]
            cache_hits=0,
            cache_misses=llm_calls_used,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )


def _eval_report(
    run_id: str = "1122334455667788",
    *,
    total_tokens: int = 1500,
    total_llm_calls: int = 3,
    usage_status: str = "mixed",
) -> EvalReport:
    m = SplitMetrics(
        tokens_by_tier={"fast": 500, "strong": 1000},
        usage_status=usage_status,  # type: ignore[arg-type]
        cache_hits=1,
        cache_misses=2,
        total_cases=1,
        tp=1,
        fn=0,
        tn_patched=1,
        post_patch_fp=0,
        eval_error_count=0,
        budget_skipped_count=0,
        recall=1.0,
        precision=1.0,
        post_patch_fp_elimination_rate=1.0,
        f1=1.0,
        total_tokens=1500,
        llm_calls_used=3,
    )
    return EvalReport(
        schema_version="1.1",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        dataset_name="ds",
        dataset_fingerprint="dfp",
        config_fingerprint="cfp",
        run_status="COMPLETED",
        total_tokens=total_tokens,
        total_llm_calls=total_llm_calls,
        tokens_by_tier={"fast": 500, "strong": 1000},
        usage_status=usage_status,  # type: ignore[arg-type]
        cache_hits=1,
        cache_misses=2,
        warnings=[],
        baselines=[
            BaselineResult(
                tokens_by_tier={"fast": 500, "strong": 1000},
                usage_status=usage_status,  # type: ignore[arg-type]
                cache_hits=1,
                cache_misses=2,
                baseline="pure_yasa_default",
                rule_bundle_hash="rh",
                playbook_hashes={},
                train=m,
                holdout=m,
                overall=m,
                case_outcomes=[],
                total_tokens=1500,
                llm_calls_used=3,
            )
        ],
    )


def test_feedback_contract_round_trip_unknown_zero_and_report_independence(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    rep = _audit_report("0123456789abcdef")
    paths = write_reports(rep, root)
    run_dir = paths.run_dir

    # Before feedback: feedback.json does not exist
    fb_path = run_dir / "feedback.json"
    assert not fb_path.exists()
    before_bytes = {
        p.name: p.read_bytes() for p in (paths.json_path, paths.markdown_path, paths.html_path)
    }

    # Helpful + no_action + duplicate + 75s + external_feedback=None round-trip
    example = {
        "schema_version": "1.0",
        "run_id": "0123456789abcdef",
        "helpful": True,
        "decision": "no_action",
        "review_seconds": 75,
        "external_feedback": None,
        "reason": "duplicate",
    }
    parsed = parse_feedback_json(json.dumps(example))
    assert parsed.helpful is True
    assert parsed.decision == "no_action"
    assert parsed.review_seconds == 75
    assert parsed.external_feedback is None
    assert parsed.reason == "duplicate"

    save_feedback(root, "0123456789abcdef", parsed)
    assert parse_feedback_json(fb_path.read_text(encoding="utf-8")) == parsed

    # Saving, updating, or deleting feedback leaves all 3 report files byte-identical
    for name, orig in before_bytes.items():
        assert (run_dir / name).read_bytes() == orig

    # Independent dimensions: helpful=False + acted, helpful=None + pending + review_seconds=0
    zero_unknown = FeedbackRecord(
        schema_version="1.0",
        run_id="0123456789abcdef",
        helpful=None,
        decision="pending",
        review_seconds=0,
        external_feedback=False,
        reason=None,
    )
    save_feedback(root, "0123456789abcdef", zero_unknown, update=True)
    reloaded = parse_feedback_json(fb_path.read_text(encoding="utf-8"))
    assert reloaded == zero_unknown

    # Auto disclosure packaging NEVER includes feedback.json
    bundle_dir = tmp_path / "bundle"
    pkg = package_disclosure_bundle(paths.json_path, bundle_dir)
    assert not (bundle_dir / "feedback.json").exists()
    assert "feedback.json" not in json.dumps(pkg.file_sha256)
    assert "feedback.json" not in pkg.index_path.read_text(encoding="utf-8")

    # Deleting feedback does not mutate report files or prevent valid stats
    fb_path.unlink()
    for name, orig in before_bytes.items():
        assert (run_dir / name).read_bytes() == orig
    stats_after_del = summarize_outcomes(root)
    assert stats_after_del.valid_runs == 1
    assert stats_after_del.unreviewed_runs == 1


@pytest.mark.parametrize(
    "bad_patch",
    [
        {"schema_version": "2.0"},
        {"run_id": "BAD_UPPER_HEX_ID"},
        {"helpful": 1},
        {"helpful": "true"},
        {"decision": "dismissed"},
        {"decision": "no_action", "reason": None},
        {"decision": "acted", "reason": "duplicate"},
        {"decision": "pending", "reason": "other"},
        {"reason": "invalid_reason"},
        {"review_seconds": -1},
        {"review_seconds": True},
        {"review_seconds": 1.5},
        {"review_seconds": "10"},
        {"external_feedback": 1},
        {"external_feedback": "yes"},
        {"extra_note": "forbidden"},
    ],
)
def test_feedback_contract_rejects_invalid_fields(bad_patch: dict[str, Any]) -> None:
    base = {
        "schema_version": "1.0",
        "run_id": "0123456789abcdef",
        "helpful": True,
        "decision": "no_action",
        "review_seconds": 30,
        "external_feedback": None,
        "reason": "duplicate",
    }
    if bad_patch.get("decision") in {"acted", "pending"} and "reason" not in bad_patch:
        candidate = base | bad_patch
    else:
        candidate = base | bad_patch
    with pytest.raises(OutcomeInvalidFeedbackError):
        parse_feedback_json(candidate)


def test_feedback_missing_keys_and_run_id_mismatch_do_not_hide_machine_data(tmp_path: Path) -> None:
    base = {
        "schema_version": "1.0",
        "run_id": "0123456789abcdef",
        "helpful": True,
        "decision": "acted",
        "review_seconds": 10,
        "external_feedback": None,
        "reason": None,
    }
    for key in list(base):
        incomplete = dict(base)
        incomplete.pop(key)
        with pytest.raises(OutcomeInvalidFeedbackError):
            parse_feedback_json(incomplete)

    root = tmp_path / "reports"
    paths = write_reports(
        _audit_report("0123456789abcdef", tokens_by_tier={"fast": 300, "strong": 700}), root
    )
    # Write feedback with mismatched run_id on disk
    (paths.run_dir / "feedback.json").write_text(
        json.dumps(base | {"run_id": "fedcba9876543210"}), encoding="utf-8"
    )
    stats = summarize_outcomes(root)
    assert stats.valid_runs == 1
    assert stats.invalid_feedback_runs == 1
    assert stats.anomalies == {"invalid_feedback": 1}
    assert stats.usage_by_status["actual"].tokens == 1000
    assert stats.usage_by_status["actual"].llm_calls == 2
    assert "1/1" not in format_outcome_stats(stats)


def test_outcomes_gitignore_contains_feedback_json() -> None:
    gi = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "feedback.json" in [line.strip() for line in gi]


def _evolution_report(
    run_id: str = "2233445566778899",
    *,
    total_tokens: int = 1500,
    total_llm_calls: int = 3,
    usage_status: str = "actual",
) -> EvolutionRunReport:
    m = SplitMetrics(
        tokens_by_tier={"fast": 500, "strong": 1000},
        usage_status=usage_status,  # type: ignore[arg-type]
        cache_hits=1,
        cache_misses=2,
        total_cases=1,
        tp=1,
        fn=0,
        tn_patched=1,
        post_patch_fp=0,
        eval_error_count=0,
        budget_skipped_count=0,
        recall=1.0,
        precision=1.0,
        post_patch_fp_elimination_rate=1.0,
        f1=1.0,
        total_tokens=1500,
        llm_calls_used=3,
    )
    b1 = BaselineResultV1(
        tokens_by_tier={"fast": 500, "strong": 1000},
        usage_status=usage_status,  # type: ignore[arg-type]
        cache_hits=1,
        cache_misses=2,
        baseline="yasa_agent_round_0",
        rule_bundle_hash="rh",
        playbook_hashes={},
        train=m,
        holdout=m,
        overall=m,
        case_outcomes=[],
        total_tokens=1500,
        llm_calls_used=3,
    )
    return EvolutionRunReport(
        schema_version="1.0",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        dataset_name="ds",
        dataset_fingerprint="dfp",
        config_fingerprint="cfp",
        run_status="COMPLETED",
        stop_reason="DRY_RUN_COMPLETE",
        dry_run=True,
        initial_baseline=b1,
        final_baseline=b1,
        rounds=[],
        upstream_leads=[],
        total_tokens=total_tokens,
        total_llm_calls=total_llm_calls,
        tokens_by_tier={"fast": 500, "strong": 1000},
        usage_status=usage_status,  # type: ignore[arg-type]
        cache_hits=1,
        cache_misses=2,
        warnings=[],
    )


def test_stats_summary_denominators_three_report_types_median_and_zero_cases(
    tmp_path: Path,
) -> None:
    # 1. Empty dir and non-run dirs + attachment-only dir -> 0 runs, 0 anomalies, N/A rates
    empty_root = tmp_path / "empty_root"
    empty_root.mkdir()
    (empty_root / "notes").mkdir()
    (empty_root / "0123456789abcdef").mkdir()
    (empty_root / "0123456789abcdef" / "audit_report.md").write_text("# md\n", encoding="utf-8")
    empty_stats = summarize_outcomes(empty_root)
    assert empty_stats.valid_runs == 0 and empty_stats.total_anomalies == 0
    empty_text = format_outcome_stats(empty_stats)
    assert "Feedback coverage: N/A" in empty_text
    assert "Helpfulness rate: N/A" in empty_text
    assert "Action rate: N/A" in empty_text
    assert "median=N/A" in empty_text

    # 2. Four runs matching spec scenario: unreviewed, pending(helpful=None, secs=None),
    #    acted(helpful=True, secs=30), no_action(helpful=True, secs=90),
    #    including PARTIAL, Audit+Eval+Evolution, and top-level usage only
    root = tmp_path / "four_runs"
    write_reports(
        _audit_report(
            "0000000000000001",
            run_status="PARTIAL",
            tokens_by_tier={"fast": 300, "strong": 700},
            llm_calls_used=2,
            usage_status="actual",
            verdict_count=10,
        ),
        root,
    )
    write_eval_reports(
        _eval_report(
            "0000000000000002", total_tokens=1500, total_llm_calls=3, usage_status="mixed"
        ),
        root,
    )
    write_evolution_reports(
        _evolution_report(
            "0000000000000003", total_tokens=1500, total_llm_calls=4, usage_status="actual"
        ),
        root,
    )
    write_reports(
        _audit_report(
            "0000000000000004",
            tokens_by_tier={"fast": 0, "strong": 0},
            llm_calls_used=0,
            usage_status="none",
            verdict_count=1,
        ),
        root,
    )
    # 0000000000000001 stays unreviewed
    save_feedback(
        root,
        "0000000000000002",
        FeedbackRecord(
            schema_version="1.0",
            run_id="0000000000000002",
            helpful=None,
            decision="pending",
            review_seconds=None,
            external_feedback=None,
            reason=None,
        ),
    )
    save_feedback(
        root,
        "0000000000000003",
        FeedbackRecord(
            schema_version="1.0",
            run_id="0000000000000003",
            helpful=True,
            decision="acted",
            review_seconds=30,
            external_feedback=None,
            reason=None,
        ),
    )
    save_feedback(
        root,
        "0000000000000004",
        FeedbackRecord(
            schema_version="1.0",
            run_id="0000000000000004",
            helpful=True,
            decision="no_action",
            review_seconds=90,
            external_feedback=None,
            reason="duplicate",
        ),
    )

    stats = summarize_outcomes(root)
    assert stats.valid_runs == 4
    assert stats.unreviewed_runs == 1
    assert stats.valid_feedback_runs == 3
    assert stats.helpful_yes == 2 and stats.helpful_no == 0 and stats.helpful_unknown == 1
    assert (
        stats.decision_pending == 1 and stats.decision_acted == 1 and stats.decision_no_action == 1
    )
    assert stats.median_review_seconds == 60.0
    assert stats.external_unknown == 4
    assert stats.usage_by_status["actual"].tokens == 2500  # 1000 + 1500
    assert stats.usage_by_status["actual"].llm_calls == 6  # 2 + 4
    assert stats.usage_by_status["mixed"].tokens == 1500
    assert stats.usage_by_status["mixed"].llm_calls == 3

    text = format_outcome_stats(stats)
    assert "Feedback coverage: 3/4" in text
    assert "Helpfulness rate: 2/2" in text
    assert "Action rate: 1/2" in text
    assert "median=60s" in text
    assert "unknown=4" in text

    # 3. Single report with helpful=False, pending, review_seconds=0 -> Action rate N/A, median=0s
    single_root = tmp_path / "single_zero"
    write_reports(_audit_report("aaaaaaaaaaaaaaaa"), single_root)
    save_feedback(
        single_root,
        "aaaaaaaaaaaaaaaa",
        FeedbackRecord(
            schema_version="1.0",
            run_id="aaaaaaaaaaaaaaaa",
            helpful=False,
            decision="pending",
            review_seconds=0,
            external_feedback=None,
            reason=None,
        ),
    )
    single_text = format_outcome_stats(summarize_outcomes(single_root))
    assert "Helpfulness rate: 0/1" in single_text
    assert "Action rate: N/A" in single_text
    assert "median=0s" in single_text


def test_stats_limits_boundary_sizes_and_traversal_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yasa_agent.outcomes as outcomes_mod

    # 1. Feedback exactly 16 KiB vs 16 KiB + 1 byte
    root = tmp_path / "fb_limits"
    paths_ok = write_reports(_audit_report("0000000000000011"), root)
    paths_over = write_reports(_audit_report("0000000000000012"), root)
    fb1 = FeedbackRecord(
        schema_version="1.0",
        run_id="0000000000000011",
        helpful=True,
        decision="acted",
        review_seconds=10,
        external_feedback=True,
        reason=None,
    )
    fb2 = fb1.model_copy(update={"run_id": "0000000000000012"})
    (paths_ok.run_dir / "feedback.json").write_bytes(
        fb1.model_dump_json().encode("utf-8").ljust(FEEDBACK_MAX_BYTES, b" ")
    )
    (paths_over.run_dir / "feedback.json").write_bytes(
        fb2.model_dump_json().encode("utf-8").ljust(FEEDBACK_MAX_BYTES + 1, b" ")
    )
    s_fb = summarize_outcomes(root)
    assert s_fb.valid_runs == 2
    assert s_fb.valid_feedback_runs == 1
    assert s_fb.invalid_feedback_runs == 1
    assert s_fb.anomalies == {"invalid_feedback": 1}

    # 2. Report size exactly 16 MiB accepted vs 16 MiB + 1 excluded
    rep_root = tmp_path / "rep_limits"
    r1 = write_reports(_audit_report("0000000000000021"), rep_root)
    r2 = write_reports(_audit_report("0000000000000022"), rep_root)
    r1.json_path.write_bytes(r1.json_path.read_bytes().ljust(REPORT_MAX_BYTES, b" "))
    r2.json_path.write_bytes(r2.json_path.read_bytes().ljust(REPORT_MAX_BYTES + 1, b" "))
    s_rep = summarize_outcomes(rep_root)
    assert s_rep.valid_runs == 1
    assert s_rep.anomalies == {"oversized_reports": 1}

    # 3. Traversal cap: at limit succeeds, > limit raises OutcomeStatsIncompleteError
    cap_root = tmp_path / "cap_root"
    cap_root.mkdir()
    for i in range(4):
        (cap_root / f"{i:016x}").mkdir()
    monkeypatch.setattr(outcomes_mod, "MAX_CANDIDATE_DIRS", 3)
    with pytest.raises(OutcomeStatsIncompleteError):
        summarize_outcomes(cap_root)
    monkeypatch.setattr(outcomes_mod, "MAX_CANDIDATE_DIRS", 4)
    assert summarize_outcomes(cap_root).valid_runs == 0
