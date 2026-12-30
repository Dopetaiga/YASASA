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


def test_review_queue_header_shows_dropped_early_stop_and_excludes_from_items(
    tmp_path: Path,
) -> None:
    store = CaseboardStore(run_id="1234567890abcdef")
    for idx in range(2):
        h = store.add_initial_hypothesis(
            title=f"Early stop victim {idx}",
            vuln_class="CWE-78",
            origin="yasa",
            planner_tier="medium",
            priority=50 - idx,
            attacker_premise="p",
            expected_failure="e",
            seed_files=[f"app/e{idx}.py"],
            seed_anchors=[AnchorRef(file_path=f"app/e{idx}.py", line_start=1, line_end=1)],
        )
        assert h is not None
    store.mark_early_stopped("Stopped after 3 consecutive DISPROVED hypotheses")
    assert store.mark_remaining_early_stop_dropped("Stopped after 3 consecutive DISPROVED") == 2

    cb_path, rq_path = write_caseboard_sidecars(store.to_report(), tmp_path / "es_out")
    cb_text = cb_path.read_text(encoding="utf-8")
    rq_text = rq_path.read_text(encoding="utf-8")
    assert '"DROPPED_EARLY_STOP"' in cb_text
    assert "Dropped (Early Stop): 2" in rq_text
    assert "Early stop victim" not in rq_text

    # AuditReport 1.2 mapping excludes DROPPED_EARLY_STOP and preserves cache_hit=True on active
    h_act = store.add_initial_hypothesis(
        title="Active cached item",
        vuln_class="CWE-22",
        origin="yasa",
        planner_tier="high",
        priority=80,
        attacker_premise="p",
        expected_failure="e",
        seed_files=["app/ok.py"],
        seed_anchors=[AnchorRef(file_path="app/ok.py", line_start=1, line_end=1)],
    )
    assert h_act is not None
    findings, verdicts = map_active_results_to_audit_entries(
        store,
        [
            HypothesisInvestigationResult(
                hypothesis_id=h_act.id,
                status="CONFIRMED",
                confidence=0.9,
                verdict_summary="Cached verified issue",
                remediation_suggestion="Validate path.",
                model_used="strong-m",
                evidence=[],
                verification_status="PASSED",
                cache_hit=True,
            ),
            HypothesisInvestigationResult(
                hypothesis_id=store.hypotheses[0].id,
                status="DROPPED_GLOBAL_BUDGET",
            ),
        ],
    )
    assert len(findings) == 1
    assert verdicts[0].cache_hit is True


def test_cli_caseboard_summary_includes_dropped_early_stop_and_pivots(tmp_path: Path) -> None:
    import sys

    from typer.testing import CliRunner

    from yasasa.cli import app, execute_audit

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")

    # Verify tri-state CLI flags parse cleanly via Typer (offline mode)
    import re

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["audit", "--help"],
        env={"COLUMNS": "140", "NO_COLOR": "1"},
    )
    assert res.exit_code == 0
    plain_help = re.sub(r"\x1b\[[0-9;]*m", "", res.output)
    assert "--overlay-entrypoints" in plain_help
    assert "--no-overlay-entrypoints" in plain_help

    def _fake_cmd(_s: Path, _r: Path, rep_dir: Path) -> list[str]:
        sarif = '{"version":"2.1.0","runs":[{"results":[]}]}'
        summary = '{"filesScanned":1,"entrypointsCount":0,"sourcesCount":0,"sinksCount":0}'
        script = (
            "import pathlib, sys; d = pathlib.Path(sys.argv[1]); "
            "d.mkdir(parents=True, exist_ok=True); "
            f"(d / 'report.sarif').write_text({sarif!r}); "
            f"(d / 'scan_summary.json').write_text({summary!r})"
        )
        return [sys.executable, "-c", script, str(rep_dir)]

    code, lines, _report = execute_audit(
        repo,
        output_dir=tmp_path / "out_cb",
        base_dir=Path(__file__).resolve().parent.parent,
        offline=True,
        cli_overrides={"audit_profile": "agent", "cache_path": tmp_path / "cb.db"},
        command_builder=_fake_cmd,
        skip_binary_check=True,
        yasa_version_override="0.3.3",
    )
    assert code in {0, 4}
    cb_lines = [ln for ln in lines if ln.startswith("Caseboard:")]
    assert len(cb_lines) == 1
    assert "dropped_early_stop=" in cb_lines[0]
    assert "pivots=" in cb_lines[0]
