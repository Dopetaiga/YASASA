"""Tests for Caseboard sidecar publishing, AuditReport 1.2 mapping, and advisory notices."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from yasasa.caseboard import (
    AnchorRef,
    CaseboardReport,
    CaseboardStore,
    UnselectedSignal,
)
from yasasa.models import (
    AuditReport,
    EvidenceCitation,
    RunTelemetry,
    ScanDiagnostics,
)
from yasasa.pipeline.agent_orchestrator import map_active_results_to_audit_entries
from yasasa.pipeline.investigator import HypothesisInvestigationResult
from yasasa.report import (
    render_advisory_markdown,
    write_caseboard_sidecars,
    write_reports,
)
from yasasa.security import RedactionError, Redactor, contains_unredacted_credential


def _minimal_report(run_id: str) -> AuditReport:
    return AuditReport(
        schema_version="1.2",
        audit_mode="agent",
        run_id=run_id,
        created_at=datetime(2026, 12, 30, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.3.3",
        target_repo_name="demo",
        repo_fingerprint="a" * 64,
        config_fingerprint="b" * 64,
        rule_manifest=None,
        playbook_hashes={},
        run_status="COMPLETED",
        scan_diagnostics=ScanDiagnostics(
            run_status="COMPLETED",
            yasa_exit_code=0,
            yasa_version="0.3.3",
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
        findings=[],
        slices_summary=[],
        verdicts=[],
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


def test_caseboard_sidecars_redacted_and_split_correctly(tmp_path: Path) -> None:
    store = CaseboardStore(run_id="0123456789abcdef")
    h_conf = store.add_initial_hypothesis(
        title="Confirmed SSRF with sk-sentinel999999999999",
        vuln_class="CWE-918:SSRF",
        origin="yasa",
        planner_tier="critical",
        priority=95,
        attacker_premise="User controls url",
        expected_failure="Internal host fetched",
        seed_files=["app/net.py"],
        seed_anchors=[AnchorRef(file_path="app/net.py", line_start=10, line_end=12)],
    )
    h_piv = store.add_initial_hypothesis(
        title="Pivot check",
        vuln_class="CWE-22",
        origin="pivot",
        planner_tier="high",
        priority=70,
        attacker_premise="p",
        expected_failure="e",
        seed_files=["app/fs.py"],
        seed_anchors=[AnchorRef(file_path="app/fs.py", line_start=5, line_end=6)],
    )
    assert h_conf and h_piv
    store.update_hypothesis(
        h_conf.id,
        status="CONFIRMED",
        verdict_summary="Direct SSRF verified",
        verified_citations=[AnchorRef(file_path="app/net.py", line_start=10, line_end=12)],
    )
    # Duplicate proposal -> DROPPED_DEDUP
    store.propose_hypothesis(
        parent_id=h_conf.id,
        title="Duplicate SSRF",
        vuln_class="CWE-918",
        planner_tier="high",
        priority=70,
        attacker_premise="p",
        expected_failure="e",
        seed_file="app/net.py",
        line_start=11,
        line_end=11,
    )
    store.add_unselected_signal(
        UnselectedSignal(
            source="sink_radar",
            file_path="app/low.py",
            line_start=99,
            vuln_class="CWE-22",
            reason="BELOW_PREFILTER_CUTOFF",
        )
    )

    report = store.to_report()
    cb_path, rq_path = write_caseboard_sidecars(
        report, tmp_path / "run_out", extra_secrets=["sk-sentinel999999999999"]
    )
    cb_text = cb_path.read_text(encoding="utf-8")
    rq_text = rq_path.read_text(encoding="utf-8")
    assert not contains_unredacted_credential(cb_text, ["sk-sentinel999999999999"])
    assert not contains_unredacted_credential(rq_text, ["sk-sentinel999999999999"])
    assert "sk-sentinel999999999999" not in cb_text
    assert "DROPPED_DEDUP" in cb_text
    assert "BELOW_PREFILTER_CUTOFF" in cb_text
    assert "DROPPED_DEDUP" not in rq_text
    assert "Confirmed SSRF" in rq_text

    # AuditReport 1.2 mapping excludes DROPPED_* and uses agent_hypothesis / agent_pivot
    p_child = store.propose_hypothesis(
        parent_id=h_conf.id,
        title="Child Pivot",
        vuln_class="CWE-78",
        planner_tier="high",
        priority=75,
        attacker_premise="p",
        expected_failure="e",
        seed_file="app/cmd.py",
        line_start=3,
        line_end=5,
    )
    assert p_child.record is not None
    findings, verdicts = map_active_results_to_audit_entries(
        store,
        [
            HypothesisInvestigationResult(
                hypothesis_id=h_conf.id,
                status="CONFIRMED",
                confidence=0.9,
                verdict_summary="Direct SSRF verified",
                remediation_suggestion="Allowlist target hosts.",
                model_used="strong-m",
                evidence=[
                    EvidenceCitation(
                        file_path="app/net.py",
                        start_line=10,
                        end_line=12,
                        symbol_or_quote="httpx.get(url)",
                        reason="sink",
                        verified=True,
                    )
                ],
                verification_status="PASSED",
            ),
            HypothesisInvestigationResult(
                hypothesis_id=p_child.record.id,
                status="CONFIRMED",
                confidence=0.88,
                verdict_summary="Pivot command exec",
                remediation_suggestion="Disable shell execution.",
                model_used="strong-m",
                evidence=[
                    EvidenceCitation(
                        file_path="app/cmd.py",
                        start_line=3,
                        end_line=5,
                        symbol_or_quote="os.system(x)",
                        reason="sink",
                        verified=True,
                    )
                ],
                verification_status="PASSED",
            ),
            HypothesisInvestigationResult(
                hypothesis_id=h_piv.id,
                status="DROPPED_SINGLE_CAP",
            ),
        ],
    )
    assert len(findings) == 2
    assert findings[0].checker_id == "agent_hypothesis"
    assert findings[0].hops == []
    assert findings[1].checker_id == "agent_pivot"
    assert findings[1].hops == []

    # Advisory transparency disclosure for agent_pivot
    base_rep = _minimal_report("0123456789abcdef")
    adv_md = render_advisory_markdown(findings[1], verdicts[1], base_rep)
    assert "autonomous pivot hypothesis-driven investigation" in adv_md
    assert "no exploit payloads" in adv_md.lower()
    assert "static taint analysis" not in adv_md.lower()
    assert "deterministic_sink_fallback" not in adv_md


def test_default_write_reports_emits_no_caseboard_and_redaction_error_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rep = _minimal_report("fedcba9876543210")
    out_def = tmp_path / "out_def"
    paths = write_reports(rep, out_def)
    assert paths.caseboard_path is None
    assert paths.review_queue_path is None
    assert not (out_def / rep.run_id / "caseboard.json").exists()
    assert not (out_def / rep.run_id / "review_queue.md").exists()

    def _boom(self: Redactor, value: str) -> str:
        raise RedactionError("forced abort")

    monkeypatch.setattr(Redactor, "json_text", _boom)
    with pytest.raises(RedactionError):
        write_caseboard_sidecars(CaseboardReport(run_id="r1"), tmp_path / "fail_out")
