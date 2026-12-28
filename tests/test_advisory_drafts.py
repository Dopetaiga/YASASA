"""Tests for defensive community advisory drafts and strict output guards (Task 5.1)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from yasa_agent.models import (
    AuditReport,
    AuditVerdict,
    ChecklistItem,
    EvidenceCitation,
    NormalizedFinding,
    RunTelemetry,
    ScanDiagnostics,
    ToolTraceStep,
    TraceHop,
    compute_finding_id,
)
from yasa_agent.report import ReportWriteError, write_reports


def _make_report(
    *,
    findings: list[NormalizedFinding],
    verdicts: list[AuditVerdict],
) -> AuditReport:
    return AuditReport(
        schema_version="1.2-draft",
        audit_mode="agent",
        run_id="adv-test",
        created_at=datetime(2026, 12, 26, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        target_repo_name="sample-repo",
        repo_fingerprint="abc",
        config_fingerprint="cfg",
        rule_manifest=None,
        playbook_hashes={},
        run_status="COMPLETED",
        scan_diagnostics=ScanDiagnostics(
            run_status="COMPLETED",
            yasa_exit_code=0,
            yasa_version="0.2.30-sim",
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures={},
            files_scanned=2,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=1,
            mem_limit_env_mb=512,
            timeout_seconds=120,
            timed_out=False,
            log_excerpt="",
            warnings=[],
        ),
        findings=findings,
        slices_summary=[],
        verdicts=verdicts,
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=1,
            llm_calls_limit=10,
            tokens_by_tier={"strong": 100},
            usage_status="actual",
            cache_hits=0,
            cache_misses=1,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )


def test_advisory_drafts_strict_filtering_redaction_and_default_off(tmp_path: Path) -> None:
    fid_ok = compute_finding_id("app/routes.py", "run", "app/helper.py", 5, "CWE-78")
    fid_hal = compute_finding_id("app/routes.py", "run", "app/helper.py", 6, "CWE-78")
    fid_sp = compute_finding_id("app/routes.py", "run", "app/helper.py", 7, "CWE-78")
    fid_fp = compute_finding_id("app/routes.py", "run", "app/helper.py", 8, "CWE-78")

    def _f(fid: str, *, checker: str = "taint_flow_python_input", attr: str = "HTTP"):
        return NormalizedFinding(
            finding_id=fid,
            checker_id=checker,
            rule_name="CWE-78:CommandInjection",
            sink_rule="shell_exec_tool",
            cwe_tag="CWE-78:CommandInjection",
            entrypoint_file="app/routes.py",
            entrypoint_func="run",
            entrypoint_attr=attr,
            sink_file="app/helper.py",
            sink_line=5,
            hops=[
                TraceHop(
                    file_path="app/helper.py",
                    start_line=5,
                    end_line=5,
                    snippet="shell_exec_tool(cmd)",
                    role="SINK",
                )
            ],
        )

    def _v(
        fid: str,
        *,
        status: str = "HIGH_CONFIDENCE",
        hal: bool = False,
        summary: str = "Direct sink reached.",
    ):
        return AuditVerdict(
            finding_id=fid,
            status=status,  # type: ignore[arg-type]
            confidence=0.95,
            falsification_summary=summary,
            remediation_suggestion="Use subprocess list and allowlist.",
            model_used="sol",
            evidence=[
                EvidenceCitation(
                    file_path="custom_runtime.py",
                    start_line=4,
                    end_line=4,
                    symbol_or_quote="os.system(cmd) ```fence```",
                    reason="Custom wrapper calls os.system",
                    verified=True,
                )
            ],
            checklist=[
                ChecklistItem(
                    question="Is route exposed?",
                    file_path="app/routes.py",
                    line=3,
                    expected_if_vulnerable="YES",
                )
            ],
            verification_status="PASSED",
            hallucination_rejected=hal,
            investigation_trace=[
                ToolTraceStep(
                    step_index=1,
                    tool_name="read_symbol_definition",
                    target_path="custom_runtime.py",
                    symbol="shell_exec_tool",
                    ok=True,
                    status_code="OK",
                    item_count=1,
                    elapsed_ms=4,
                )
            ],
        )

    report = _make_report(
        findings=[
            _f(fid_ok),
            _f(fid_hal),
            _f(fid_sp, checker="single_pass_llm", attr="single_pass_llm"),
            _f(fid_fp),
        ],
        verdicts=[
            _v(fid_ok, summary="Direct sink with leaked sk-secret-999999999999"),
            _v(fid_hal, hal=True),
            _v(fid_sp),
            _v(fid_fp, status="FALSE_POSITIVE"),
        ],
    )

    # Default off: NO advisories/ directory created!
    out_default = tmp_path / "out_default"
    paths_def = write_reports(report, out_default)
    assert paths_def.advisory_paths == {}
    assert not (out_default / report.run_id / "advisories").exists()

    # Explicitly enabled: ONLY fid_ok emitted, redacted, linked in md & html!
    out_adv = tmp_path / "out_adv"
    paths_adv = write_reports(
        report,
        out_adv,
        extra_secrets=["sk-secret-999999999999"],
        emit_advisories=True,
    )
    assert list(paths_adv.advisory_paths) == [fid_ok]
    draft_path = paths_adv.advisory_paths[fid_ok]
    assert draft_path == out_adv / report.run_id / "advisories" / f"{fid_ok}.md"
    draft_text = draft_path.read_text(encoding="utf-8")
    assert "sk-secret-999999999999" not in draft_text
    assert "no exploit payloads" in draft_text.lower()
    assert "````" in draft_text  # Dynamic fence escapes inner ```fence```
    assert f"advisories/{fid_ok}.md" in paths_adv.markdown_path.read_text(encoding="utf-8")
    assert f"advisories/{fid_ok}.md" in paths_adv.html_path.read_text(encoding="utf-8")
    assert "read_symbol_definition" in paths_adv.markdown_path.read_text(encoding="utf-8")
    assert "read_symbol_definition" in paths_adv.html_path.read_text(encoding="utf-8")


def test_advisory_rejects_unsafe_finding_id_and_symlink_advisories_dir(tmp_path: Path) -> None:
    bad_fid = "../escape"
    finding = NormalizedFinding(
        finding_id=bad_fid,
        checker_id="taint_flow_python_input",
        rule_name="CWE-78",
        cwe_tag="CWE-78",
        entrypoint_file="a.py",
        entrypoint_func="f",
        entrypoint_attr="HTTP",
        sink_file="a.py",
        sink_line=1,
        hops=[],
    )
    verdict = AuditVerdict(
        finding_id=bad_fid,
        status="HIGH_CONFIDENCE",
        confidence=0.9,
        falsification_summary="ok",
        remediation_suggestion="fix",
        model_used="sol",
        evidence=[
            EvidenceCitation(
                file_path="a.py",
                start_line=1,
                end_line=1,
                symbol_or_quote="os.system",
                reason="sink",
                verified=True,
            )
        ],
        checklist=[],
        verification_status="PASSED",
        hallucination_rejected=False,
    )
    bad_report = _make_report(findings=[finding], verdicts=[verdict])
    with pytest.raises(ReportWriteError):
        write_reports(bad_report, tmp_path / "out_bad_id", emit_advisories=True)
    assert not (tmp_path / "escape.md").exists()

    # Symlink run_dir rejected
    good_fid = compute_finding_id("a.py", "f", "a.py", 1, "CWE-78")
    good_report = _make_report(
        findings=[finding.model_copy(update={"finding_id": good_fid})],
        verdicts=[verdict.model_copy(update={"finding_id": good_fid})],
    )
    out_sym = tmp_path / "out_sym"
    out_sym.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (out_sym / good_report.run_id).symlink_to(outside)
    with pytest.raises(ReportWriteError):
        write_reports(good_report, out_sym, emit_advisories=True)
    assert list(outside.iterdir()) == []
