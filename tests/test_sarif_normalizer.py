"""Tests for SARIF normalization, deduplication, parse failure extraction, and INVALID_OUTPUT."""

from __future__ import annotations

import json
from pathlib import Path

from yasa_agent.models import compute_finding_id
from yasa_agent.runner.normalizer import (
    evaluate_scan_outputs,
    normalize_sarif,
    parse_parse_failures,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_normalize_sarif_deduplicates_preferring_http_and_matches_finding_id() -> None:
    sarif_path = FIXTURES_DIR / "sample_report.sarif"
    findings, err, warnings = normalize_sarif(sarif_path)

    assert err is None
    assert warnings == []
    assert findings is not None
    assert len(findings) == 1

    finding = findings[0]
    assert finding.entrypoint_attr == "HTTP"
    assert finding.duplicate_count == 2
    assert finding.entrypoint_file == "app/routes.py"
    assert finding.entrypoint_func == "run_ping"
    assert finding.sink_file == "app/helper.py"
    assert finding.sink_line == 12
    assert finding.rule_name == "python_cmd_injection"
    assert finding.finding_id == compute_finding_id(
        "app/routes.py", "run_ping", "app/helper.py", 12, "python_cmd_injection"
    )
    assert len(finding.hops) == 3


def test_parse_failure_logs_mark_run_partial() -> None:
    log_text = (FIXTURES_DIR / "sample_parse_failures.log").read_text(encoding="utf-8")
    failures = parse_parse_failures(log_text)
    assert failures == {
        "app/bad_expr.py": "line 36 unexpected ','",
        "app/legacy_syntax.py": "unexpected token in except clause",
    }

    status, findings, summary, parsed_failures, _warnings = evaluate_scan_outputs(
        exit_code=0,
        timed_out=False,
        sarif_path=FIXTURES_DIR / "sample_report.sarif",
        summary_path=FIXTURES_DIR / "sample_scan_summary.json",
        log_text=log_text,
    )
    assert status == "PARTIAL"
    assert len(findings) == 1
    assert summary.files_scanned == 5
    assert len(parsed_failures) == 2


def test_valid_empty_sarif_confirms_completed(tmp_path: Path) -> None:
    sarif = tmp_path / "report.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), encoding="utf-8")
    summary = tmp_path / "scan_summary.json"
    summary.write_text(json.dumps({"filesScanned": 3, "findingsCount": 0}), encoding="utf-8")

    status, findings, counts, failures, warnings = evaluate_scan_outputs(
        exit_code=0,
        timed_out=False,
        sarif_path=sarif,
        summary_path=summary,
        log_text="",
    )
    assert status == "COMPLETED"
    assert findings == []
    assert counts.files_scanned == 3
    assert failures == {}
    assert warnings == []


def test_invalid_output_when_missing_corrupted_or_contradictory(tmp_path: Path) -> None:
    # 1. Both outputs missing
    status, *_ = evaluate_scan_outputs(
        exit_code=0,
        timed_out=False,
        sarif_path=tmp_path / "missing.sarif",
        summary_path=tmp_path / "missing.json",
        log_text="",
    )
    assert status == "INVALID_OUTPUT"

    # 2. Corrupted SARIF
    bad_sarif = tmp_path / "bad.sarif"
    bad_sarif.write_text("{corrupt", encoding="utf-8")
    status, *_ = evaluate_scan_outputs(
        exit_code=0,
        timed_out=False,
        sarif_path=bad_sarif,
        summary_path=tmp_path / "missing.json",
        log_text="",
    )
    assert status == "INVALID_OUTPUT"

    # 3. Contradiction: summary says 2 findings, SARIF says 0
    empty_sarif = tmp_path / "empty.sarif"
    empty_sarif.write_text(
        json.dumps({"version": "2.1.0", "runs": [{"results": []}]}), encoding="utf-8"
    )
    contradicting_summary = tmp_path / "summary.json"
    contradicting_summary.write_text(json.dumps({"findingsCount": 2}), encoding="utf-8")
    status, *_ = evaluate_scan_outputs(
        exit_code=0,
        timed_out=False,
        sarif_path=empty_sarif,
        summary_path=contradicting_summary,
        log_text="",
    )
    assert status == "INVALID_OUTPUT"

    # 4. Missing SARIF and summary omits findingsCount (cannot confirm zero!)
    ambiguous_summary = tmp_path / "ambiguous.json"
    ambiguous_summary.write_text(json.dumps({"filesScanned": 4}), encoding="utf-8")
    status, *_ = evaluate_scan_outputs(
        exit_code=0,
        timed_out=False,
        sarif_path=tmp_path / "missing.sarif",
        summary_path=ambiguous_summary,
        log_text="",
    )
    assert status == "INVALID_OUTPUT"
