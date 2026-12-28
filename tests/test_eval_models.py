import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from yasa_agent.eval import (
    BaselineResult,
    BaselineResultV1,
    BenchmarkManifest,
    CaseEvalOutcomeV1,
    CvePairCase,
    EvalReport,
    EvalReportV1,
    EvolutionRunReport,
    FailureAttribution,
    RoundRecord,
    SplitMetrics,
    export_eval_report_json_schema,
    export_eval_report_v1_json_schema,
    export_evolution_report_json_schema,
    parse_eval_report_json,
)

CASE = {
    "case_id": "one",
    "split": "train",
    "cwe_tag": "sample",
    "source_kind": "local_dir",
    "pre_patch_ref": "before",
    "post_patch_ref": "after",
    "target_file": "src/example.py",
    "target_lines": [1, 3],
}
USAGE = {"tokens_by_tier": {}, "usage_status": "none", "cache_hits": 0, "cache_misses": 0}
METRICS = {
    **USAGE,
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
ATTRIBUTION = {
    "case_id": "one",
    "failure_type": "FN",
    "category": "PLAYBOOK_MISJUDGMENT",
    "confidence": 0.8,
    "summary": "example",
    "suggested_target_artifact": None,
    "suggested_symbol_or_hint": None,
    "deterministic": True,
}
ROUND = {
    **USAGE,
    "round_index": 1,
    "attributions": [ATTRIBUTION],
    "candidate_patch": None,
    "decision": "REJECTED_PRECHECK",
    "decision_reason": "invalid input",
    "committed": False,
    "before_rule_hash": "initial",
    "after_rule_hash": "initial",
    "before_playbook_hashes": {},
    "after_playbook_hashes": {},
    "tokens_used": 0,
    "llm_calls_used": 0,
}
ACCEPTED = {
    **ROUND,
    "candidate_patch": {
        "target_rel_path": "artifacts/rules/example.json",
        "patch_kind": "rule_json",
        "rationale": "example",
        "new_content": "{}",
        "unified_diff": "+{}",
    },
    "decision": "ACCEPTED",
    "decision_reason": "passed",
    "train_metrics": METRICS,
    "holdout_metrics": METRICS,
}
ROOT = {
    **USAGE,
    "run_id": "run",
    "created_at": "2026-12-26T16:00:00+08:00",
    "app_version": "test",
    "yasa_version": "fixture",
    "dataset_name": "sample",
    "dataset_fingerprint": "dataset",
    "config_fingerprint": "config",
    "run_status": "COMPLETED",
    "total_tokens": 0,
    "total_llm_calls": 0,
    "warnings": [],
}


def _baseline() -> BaselineResultV1:
    outcomes = [
        CaseEvalOutcomeV1(
            case_id=case_id,
            split=split,
            cwe_tag="sample",
            pre_patch_status="TP",
            post_patch_status="TN_PATCHED",
            pre_run_status="COMPLETED",
            post_run_status="COMPLETED",
            matched_pre_finding_ids=["id"],
            matched_post_finding_ids=[],
            tokens_used=0,
            cache_hits=0,
            notes=[],
        )
        for case_id, split in [("one", "train"), ("two", "holdout")]
    ]
    return BaselineResultV1(
        **USAGE,
        baseline="yasa_agent_round_0",
        rule_bundle_hash="initial",
        playbook_hashes={},
        train=METRICS,
        holdout=METRICS,
        overall=METRICS | {"total_cases": 2, "tp": 2, "tn_patched": 2},
        case_outcomes=outcomes,
        total_tokens=0,
        llm_calls_used=0,
    )


def _evolution(**updates: Any) -> EvolutionRunReport:
    baseline = _baseline()
    data = dict(
        **ROOT,
        stop_reason="DRY_RUN_COMPLETE",
        dry_run=True,
        initial_baseline=baseline,
        final_baseline=baseline,
        rounds=[ACCEPTED],
        upstream_leads=[],
    )
    return EvolutionRunReport.model_validate(data | updates)


def _round_trip(report: EvalReport | EvalReportV1 | EvolutionRunReport) -> None:
    payload = report.model_dump_json()
    expected = "1.1" if isinstance(report, EvalReport) else "1.0"
    assert json.loads(payload)["schema_version"] == expected
    assert json.loads(payload)["created_at"] == "2026-12-26T08:00:00Z"
    assert report.created_at.tzinfo is UTC
    assert type(report).model_validate_json(payload) == report
    with pytest.raises(ValidationError, match="created_at"):
        type(report).model_validate(report.model_dump() | {"created_at": datetime(2026, 12, 26)})


def test_independent_reports_and_schemas() -> None:
    report = EvalReport(**ROOT, baselines=[_baseline().model_dump()])
    _round_trip(report)
    _round_trip(EvalReportV1(**ROOT, baselines=[_baseline()]))
    evolution = _evolution()
    _round_trip(evolution)
    assert evolution.rounds[0].committed is False
    assert evolution.initial_baseline == evolution.final_baseline
    current = export_eval_report_json_schema()
    assert current == EvalReport.model_json_schema()
    assert current["additionalProperties"] is False
    assert current["properties"]["schema_version"]["default"] == "1.1"
    assert current["properties"]["schema_version"]["enum"] == ["1.1", "1.1-draft"]
    schemas = Path(__file__).resolve().parents[1] / "artifacts" / "schemas"
    for name, schema in [
        ("eval_report_v1.0", export_eval_report_v1_json_schema()),
        ("evolution_report_v1.0", export_evolution_report_json_schema()),
    ]:
        assert schema == json.loads((schemas / f"{name}.schema.json").read_bytes())
        assert schema["additionalProperties"] is False
        assert schema["properties"]["schema_version"]["enum"] == ["1.0-draft", "1.0"]
        assert schema["properties"]["schema_version"]["default"] == "1.0"
    with pytest.raises(ValidationError, match="rounds"):
        EvalReport(**ROOT, baselines=[], rounds=[])
    with pytest.raises(ValidationError, match="baselines"):
        _evolution(baselines=[])
    with pytest.raises(ValidationError) as exc:
        EvalReport.model_validate(report.model_dump() | {"run_status": "private-value"})
    assert "private-value" not in str(exc.value)


@pytest.mark.parametrize("baseline", ["yasa_agent_locator", "yasa_single_shot"])
def test_versioned_nested_contracts(baseline: str) -> None:
    historical = _baseline().model_dump()
    for version in ("1.0", "1.0-draft"):
        data = ROOT | {"schema_version": version, "baselines": [historical]}
        parsed = parse_eval_report_json(json.dumps(data).encode())
        assert type(parsed) is EvalReportV1
        assert type(parsed.baselines[0]) is BaselineResultV1
        assert type(parsed.baselines[0].case_outcomes[0]) is CaseEvalOutcomeV1
        assert "language" not in parsed.baselines[0].case_outcomes[0].model_dump()
    extended = _baseline().model_dump()
    extended["case_outcomes"][0]["language"] = "typescript"
    for invalid in (extended, historical | {"baseline": baseline}):
        with pytest.raises(ValidationError):
            _evolution(initial_baseline=invalid, final_baseline=invalid)
        with pytest.raises(ValidationError):
            parse_eval_report_json(ROOT | {"schema_version": "1.0", "baselines": [invalid]})
    extended["baseline"] = baseline
    for version in ("1.1", "1.1-draft"):
        parsed = parse_eval_report_json(ROOT | {"schema_version": version, "baselines": [extended]})
        assert type(parsed) is EvalReport
        assert parsed.baselines[0].case_outcomes[0].language == "typescript"
        assert parse_eval_report_json(parsed.model_dump_json()) == parsed
    with pytest.raises(ValidationError):
        _evolution(initial_baseline=parsed.baselines[0], final_baseline=parsed.baselines[0])


@pytest.mark.parametrize(
    "invalid", [{}, {"schema_version": "private-value"}, {"schema_version": []}]
)
def test_eval_parse_requires_known_version(invalid: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="schema_version") as exc:
        parse_eval_report_json(ROOT | {"baselines": []} | invalid)
    assert "private-value" not in str(exc.value)


@pytest.mark.parametrize("status", ["CONFIG_ERROR", "ABORTED_ERROR", "ENGINE_ERROR", "PARTIAL"])
def test_early_failure(status: str) -> None:
    data = ROOT | {
        "run_status": status,
        "yasa_version": None,
        "dataset_name": None,
        "dataset_fingerprint": None,
        "config_fingerprint": None,
        "warnings": ["baseline unavailable"],
    }
    _round_trip(EvalReport(**data, baselines=[]))
    reason = {"ENGINE_ERROR": "ABORTED_ERROR", "PARTIAL": "BUDGET_EXHAUSTED"}.get(status, status)
    report = EvolutionRunReport(
        **data, dry_run=False, stop_reason=reason, rounds=[], upstream_leads=[]
    )
    assert report.initial_baseline is report.final_baseline is None
    _round_trip(report)


@pytest.mark.parametrize("decision", ["REJECTED_PRECHECK", "NO_CANDIDATE"])
def test_unevaluated_round(decision: str) -> None:
    data = ROUND | {"decision": decision}
    report = _evolution(rounds=[data], stop_reason="CONVERGED")
    _round_trip(report)
    record = report.rounds[0]
    assert record.train_metrics is record.holdout_metrics is None
    assert record.committed is False
    for invalid in [
        {"train_metrics": METRICS},
        {"holdout_metrics": METRICS},
        {"committed": True},
        {"committed": None},
    ]:
        with pytest.raises(ValidationError):
            RoundRecord.model_validate(data | invalid)


def test_interrupted_and_completed_gates() -> None:
    record = RoundRecord.model_validate(ACCEPTED | {"decision": None, "holdout_metrics": None})
    assert record.train_metrics is not None and record.holdout_metrics is None
    assert not record.committed
    rolled_back = ACCEPTED | {"decision": "ROLLED_BACK"}
    _round_trip(_evolution(rounds=[rolled_back], dry_run=False, stop_reason="MAX_ROUNDS_REACHED"))
    committed = ACCEPTED | {"committed": True, "after_rule_hash": "updated"}
    updated = _baseline().model_copy(
        update={"baseline": "yasa_agent_round_n", "rule_bundle_hash": "updated"}
    )
    _round_trip(
        _evolution(
            rounds=[committed],
            dry_run=False,
            stop_reason="MAX_ROUNDS_REACHED",
            final_baseline=updated,
        )
    )
    for invalid in [
        ACCEPTED | {"train_metrics": None},
        rolled_back | {"holdout_metrics": None},
        ACCEPTED | {"candidate_patch": None},
        ACCEPTED | {"decision": None, "committed": True},
        rolled_back | {"committed": True},
        committed | {"after_rule_hash": None},
        ROUND | {"decision": "NO_CANDIDATE", "candidate_patch": ACCEPTED["candidate_patch"]},
        ROUND | {"round_index": 0},
    ]:
        with pytest.raises(ValidationError):
            RoundRecord.model_validate(invalid)
    with pytest.raises(ValidationError):
        _evolution(rounds=[committed])
    with pytest.raises(ValidationError):
        _evolution(final_baseline=updated)


def test_commit_failures() -> None:
    aborted = dict(dry_run=False, run_status="ABORTED_ERROR", stop_reason="ABORTED_ERROR")
    _round_trip(_evolution(**aborted, warnings=["replacement failed"]))
    unverified = ACCEPTED | {
        "committed": None,
        "after_rule_hash": None,
        "after_playbook_hashes": None,
        "decision_reason": "readback failed",
    }
    data = aborted | {
        "rounds": [unverified],
        "final_baseline": None,
        "warnings": ["readback failed"],
    }
    _round_trip(_evolution(**data))
    for kind, known_hashes in [
        ("rule_json", {"after_rule_hash": "unconfirmed"}),
        ("playbook_md", {"after_playbook_hashes": {}}),
    ]:
        patch = ACCEPTED["candidate_patch"] | {"patch_kind": kind}
        with pytest.raises(ValidationError):
            RoundRecord.model_validate(unverified | {"candidate_patch": patch} | known_hashes)
    for invalid in [
        {"run_status": "COMPLETED"},
        {"stop_reason": "CONFIG_ERROR"},
        {"final_baseline": _baseline()},
        {"rounds": [unverified, ROUND]},
        {"dry_run": True},
    ]:
        with pytest.raises(ValidationError):
            _evolution(**(data | invalid))


@pytest.mark.parametrize("status", ["actual", "mixed", "estimated", "none"])
def test_usage_at_each_level(status: str) -> None:
    usage = USAGE | {"tokens_by_tier": {"fast": 2, "strong": 3}, "usage_status": status}
    for model, payload in [
        (SplitMetrics, METRICS),
        (BaselineResult, _baseline().model_dump()),
        (RoundRecord, ROUND),
        (EvalReport, ROOT | {"baselines": []}),
        (EvolutionRunReport, _evolution().model_dump()),
    ]:
        assert model.model_validate(payload | usage).tokens_by_tier == usage["tokens_by_tier"]
        for bad in [{"tokens_by_tier": {"fast": -1}}, {"cache_misses": -1}, {"usage_status": "x"}]:
            with pytest.raises(ValidationError):
                model.model_validate(payload | bad)


@pytest.mark.parametrize("invalid", [float("nan"), float("inf"), -float("inf"), -0.1, 1.1])
def test_ratios_and_confidence(invalid: float) -> None:
    for field in ["precision", "recall", "f1", "post_patch_fp_elimination_rate"]:
        with pytest.raises(ValidationError):
            SplitMetrics.model_validate(METRICS | {field: invalid})
    with pytest.raises(ValidationError):
        FailureAttribution.model_validate(ATTRIBUTION | {"confidence": invalid})


def test_manifest_and_defaults() -> None:
    train = CvePairCase.model_validate(CASE)
    assert train.language == "python"
    for language in ("python", "javascript", "typescript", "auto"):
        assert CvePairCase.model_validate(CASE | {"language": language}).language == language
    holdout = CvePairCase.model_validate(
        CASE
        | {"split": "holdout", "case_id": "two", "source_kind": "git_commit", "repo_url": "repo"}
    )
    train.include_subdirs.append("src")
    assert holdout.include_subdirs == []
    assert BenchmarkManifest(dataset_name="test", cases=[train, holdout]).line_tolerance == 5
    for cases in ([], [train], [holdout], [train, train, holdout]):
        with pytest.raises(ValidationError):
            BenchmarkManifest(dataset_name="test", cases=cases)


@pytest.mark.parametrize(
    "invalid",
    [
        {"language": "ruby"},
        {"target_lines": [2, 1]},
        {"target_lines": [0, 1]},
        {"target_lines": [True, 2]},
        {"target_file": ""},
        {"target_file": "/src/file"},
        {"target_file": "src/../file"},
        {"target_file": "C:/absolute"},
        {"include_subdirs": ["src", "../outside"]},
        {"include_subdirs": ["/absolute"]},
        {"include_subdirs": [r"src\..\outside"]},
        {"source_kind": "git_commit"},
        {"source_kind": "git_commit", "repo_url": "   "},
    ],
)
def test_invalid_manifest_case(invalid: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        CvePairCase.model_validate(CASE | invalid)
