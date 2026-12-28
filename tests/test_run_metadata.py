"""Contracts and consumer isolation tests for target report versions (Task 2.1)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from yasa_agent.eval import (
    EvalReport,
    EvalReportV12,
    EvolutionRunReport,
    EvolutionRunReportV11,
    parse_eval_report_json,
    parse_evolution_report_json,
)
from yasa_agent.eval.reporting import (
    render_eval_html,
    render_eval_markdown,
    render_evolution_html,
    render_evolution_markdown,
    sanitize_eval_report,
    sanitize_evolution_report,
)
from yasa_agent.eval.scorer import ContractVersionError, validate_frozen_audit_report
from yasa_agent.models import AuditReport, AuditReportV13, parse_audit_report_json
from yasa_agent.report import (
    DisclosureConfigError,
    package_disclosure_bundle,
    render_html,
    render_markdown,
    sanitize_report,
)


def _audit_dict(
    *, version: str = "1.2", elapsed_ms: Any = None, include_elapsed: bool = False
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": version,
        "audit_mode": "agent",
        "run_id": "0123456789abcdef",
        "created_at": "2026-12-28T16:00:00+08:00",
        "app_version": "0.1.0",
        "yasa_version": "0.2.30-sim",
        "target_repo_name": "demo",
        "repo_fingerprint": "repo-fp",
        "config_fingerprint": "cfg-fp",
        "rule_manifest": None,
        "playbook_hashes": {},
        "run_status": "COMPLETED",
        "scan_diagnostics": {
            "run_status": "COMPLETED",
            "yasa_exit_code": 0,
            "yasa_version": "0.2.30-sim",
            "excluded_dirs": [],
            "skipped_symlinks": {},
            "parse_failures": {},
            "files_scanned": 1,
            "entrypoints_count": 1,
            "sources_count": 1,
            "sinks_count": 1,
            "mem_limit_env_mb": 512,
            "timeout_seconds": 60,
            "timed_out": False,
            "log_excerpt": "",
            "warnings": [],
        },
        "findings": [],
        "slices_summary": [],
        "verdicts": [],
        "telemetry": {
            "stage_timings_ms": {"SCAN": 100},
            "llm_calls_used": 2,
            "llm_calls_limit": 20,
            "tokens_by_tier": {"fast": 300, "strong": 700},
            "usage_status": "actual",
            "cache_hits": 1,
            "cache_misses": 1,
            "hallucination_rejected_count": 0,
            "budget_tripped": False,
        },
    }
    if include_elapsed:
        data["elapsed_ms"] = elapsed_ms
    return data


def _split_metrics() -> dict[str, Any]:
    return {
        "tokens_by_tier": {"fast": 0, "strong": 0},
        "usage_status": "none",
        "cache_hits": 0,
        "cache_misses": 0,
        "total_cases": 1,
        "tp": 1,
        "fn": 0,
        "tn_patched": 1,
        "post_patch_fp": 0,
        "eval_error_count": 0,
        "budget_skipped_count": 0,
        "recall": 1.0,
        "precision": 1.0,
        "post_patch_fp_elimination_rate": 1.0,
        "f1": 1.0,
        "total_tokens": 0,
        "llm_calls_used": 0,
    }


def _eval_dict(
    *, version: str = "1.1", elapsed_ms: Any = None, include_elapsed: bool = False
) -> dict[str, Any]:
    m = _split_metrics()
    data: dict[str, Any] = {
        "schema_version": version,
        "run_id": "1122334455667788",
        "created_at": "2026-12-28T16:00:00+08:00",
        "app_version": "0.1.0",
        "yasa_version": "0.2.30-sim",
        "dataset_name": "ds",
        "dataset_fingerprint": "dfp",
        "config_fingerprint": "cfp",
        "run_status": "COMPLETED",
        "total_tokens": 1500,
        "total_llm_calls": 4,
        "tokens_by_tier": {"fast": 500, "strong": 1000},
        "usage_status": "actual",
        "cache_hits": 1,
        "cache_misses": 3,
        "warnings": [],
        "baselines": [
            {
                "tokens_by_tier": {"fast": 500, "strong": 1000},
                "usage_status": "actual",
                "cache_hits": 1,
                "cache_misses": 3,
                "baseline": "yasa_agent_locator",
                "rule_bundle_hash": "rh",
                "playbook_hashes": {},
                "train": m,
                "holdout": m,
                "overall": m,
                "case_outcomes": [
                    {
                        "case_id": "c1",
                        "split": "train",
                        "cwe_tag": "CWE-78",
                        "pre_patch_status": "TP",
                        "post_patch_status": "TN_PATCHED",
                        "pre_run_status": "COMPLETED",
                        "post_run_status": "COMPLETED",
                        "matched_pre_finding_ids": ["f1"],
                        "matched_post_finding_ids": [],
                        "tokens_used": 100,
                        "cache_hits": 0,
                        "notes": [],
                        "language": "typescript",
                    }
                ],
                "total_tokens": 1500,
                "llm_calls_used": 4,
            }
        ],
    }
    if include_elapsed:
        data["elapsed_ms"] = elapsed_ms
    return data


def _evolution_dict(
    *, version: str = "1.0", elapsed_ms: Any = None, include_elapsed: bool = False
) -> dict[str, Any]:
    m = _split_metrics()
    baseline_v1 = {
        "tokens_by_tier": {"fast": 500, "strong": 1000},
        "usage_status": "actual",
        "cache_hits": 1,
        "cache_misses": 3,
        "baseline": "yasa_agent_round_0",
        "rule_bundle_hash": "rh",
        "playbook_hashes": {},
        "train": m,
        "holdout": m,
        "overall": m,
        "case_outcomes": [
            {
                "case_id": "c1",
                "split": "train",
                "cwe_tag": "CWE-78",
                "pre_patch_status": "TP",
                "post_patch_status": "TN_PATCHED",
                "pre_run_status": "COMPLETED",
                "post_run_status": "COMPLETED",
                "matched_pre_finding_ids": ["f1"],
                "matched_post_finding_ids": [],
                "tokens_used": 100,
                "cache_hits": 0,
                "notes": [],
            }
        ],
        "total_tokens": 1500,
        "llm_calls_used": 4,
    }
    data: dict[str, Any] = {
        "schema_version": version,
        "run_id": "abcdef0123456789",
        "created_at": "2026-12-28T16:00:00+08:00",
        "app_version": "0.1.0",
        "yasa_version": "0.2.30-sim",
        "dataset_name": "ds",
        "dataset_fingerprint": "dfp",
        "config_fingerprint": "cfp",
        "run_status": "COMPLETED",
        "stop_reason": "DRY_RUN_COMPLETE",
        "dry_run": True,
        "initial_baseline": baseline_v1,
        "final_baseline": baseline_v1,
        "rounds": [],
        "upstream_leads": [],
        "total_tokens": 1500,
        "total_llm_calls": 4,
        "tokens_by_tier": {"fast": 500, "strong": 1000},
        "usage_status": "actual",
        "cache_hits": 1,
        "cache_misses": 3,
        "warnings": [],
    }
    if include_elapsed:
        data["elapsed_ms"] = elapsed_ms
    return data


def test_target_report_contracts_elapsed_ms_round_trip() -> None:
    # Default models remain frozen 1.2 / 1.1 / 1.0 without elapsed_ms
    a12 = parse_audit_report_json(_audit_dict(version="1.2"))
    assert type(a12) is AuditReport and "elapsed_ms" not in a12.model_dump()
    e11 = parse_eval_report_json(_eval_dict(version="1.1"))
    assert type(e11) is EvalReport and "elapsed_ms" not in e11.model_dump()
    ev10 = parse_evolution_report_json(_evolution_dict(version="1.0"))
    assert type(ev10) is EvolutionRunReport and "elapsed_ms" not in ev10.model_dump()

    for model_fn, payload in (
        (
            parse_audit_report_json,
            _audit_dict(version="1.2", elapsed_ms=1200, include_elapsed=True),
        ),
        (parse_eval_report_json, _eval_dict(version="1.1", elapsed_ms=1200, include_elapsed=True)),
        (
            parse_evolution_report_json,
            _evolution_dict(version="1.0", elapsed_ms=1200, include_elapsed=True),
        ),
    ):
        with pytest.raises(ValidationError):
            model_fn(payload)

    # Target models round-trip elapsed_ms=1200 and elapsed_ms=0 cleanly
    for ms in (0, 1200):
        a13 = parse_audit_report_json(
            _audit_dict(version="1.3", elapsed_ms=ms, include_elapsed=True)
        )
        assert type(a13) is AuditReportV13 and a13.elapsed_ms == ms
        assert a13.created_at.isoformat() == "2026-12-28T08:00:00+00:00"
        assert parse_audit_report_json(sanitize_report(a13).model_dump_json()) == a13
        assert f"{ms} ms" in render_markdown(a13) and f"{ms} ms" in render_html(a13)

        e12 = parse_eval_report_json(_eval_dict(version="1.2", elapsed_ms=ms, include_elapsed=True))
        assert type(e12) is EvalReportV12 and e12.elapsed_ms == ms
        assert parse_eval_report_json(sanitize_eval_report(e12).model_dump_json()) == e12
        assert e12.total_tokens == 1500
        assert f"耗时 {ms} ms" in render_eval_markdown(e12)
        assert f"耗时 {ms} ms" in render_eval_html(e12)

        ev11 = parse_evolution_report_json(
            _evolution_dict(version="1.1", elapsed_ms=ms, include_elapsed=True)
        )
        assert type(ev11) is EvolutionRunReportV11 and ev11.elapsed_ms == ms
        assert (
            parse_evolution_report_json(sanitize_evolution_report(ev11).model_dump_json()) == ev11
        )
        assert ev11.total_tokens == 1500
        assert f"耗时 {ms} ms" in render_evolution_markdown(ev11)
        assert f"耗时 {ms} ms" in render_evolution_html(ev11)

    # EvolutionRunReport 1.1 preserves V1 nested isolation (rejects 1.1 Eval extensions)
    ev11_bad = _evolution_dict(version="1.1", elapsed_ms=1200, include_elapsed=True)
    ev11_bad["initial_baseline"]["baseline"] = "yasa_agent_locator"
    with pytest.raises(ValidationError):
        parse_evolution_report_json(ev11_bad)


@pytest.mark.parametrize("bad_elapsed", [None, -1, True, False, 12.0, 1.5, "1200", "0"])
def test_target_report_contracts_reject_invalid_elapsed_ms(bad_elapsed: Any) -> None:
    for parser, builder, version in (
        (parse_audit_report_json, _audit_dict, "1.3"),
        (parse_eval_report_json, _eval_dict, "1.2"),
        (parse_evolution_report_json, _evolution_dict, "1.1"),
    ):
        missing = builder(version=version, include_elapsed=False)
        with pytest.raises(ValidationError, match="elapsed_ms"):
            parser(missing)
        invalid = builder(version=version, elapsed_ms=bad_elapsed, include_elapsed=True)
        with pytest.raises(ValidationError, match="elapsed_ms"):
            parser(invalid)
        with pytest.raises(ValidationError, match="elapsed_ms"):
            parser(json.dumps(invalid))


def test_frozen_consumers_reject_unfrozen_target_contract_versions(tmp_path: Path) -> None:
    a13 = parse_audit_report_json(_audit_dict(version="1.3", elapsed_ms=1200, include_elapsed=True))
    a13_draft = parse_audit_report_json(
        _audit_dict(version="1.3-draft", elapsed_ms=1200, include_elapsed=True)
    )
    for item in (a13, a13_draft):
        with pytest.raises(ContractVersionError):
            validate_frozen_audit_report(item)
        with pytest.raises(ContractVersionError):
            validate_frozen_audit_report(item.model_dump_json())

    a12_path = tmp_path / "a12.json"
    a12_path.write_text(
        parse_audit_report_json(_audit_dict(version="1.2")).model_dump_json(), encoding="utf-8"
    )
    a13_path = tmp_path / "a13.json"
    a13_path.write_text(a13.model_dump_json(), encoding="utf-8")
    with pytest.raises(DisclosureConfigError):
        package_disclosure_bundle(a13_path, tmp_path / "bundle_a13")

    e12 = parse_eval_report_json(_eval_dict(version="1.2", elapsed_ms=1200, include_elapsed=True))
    e12_path = tmp_path / "e12.json"
    e12_path.write_text(e12.model_dump_json(), encoding="utf-8")
    with pytest.raises(DisclosureConfigError):
        package_disclosure_bundle(a12_path, tmp_path / "bundle_e12", eval_report_path=e12_path)
