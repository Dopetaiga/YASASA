import json
import os
from pathlib import Path

import pytest

from yasa_agent.eval import reporting
from yasa_agent.eval.models import (
    BaselineResult,
    BaselineResultV1,
    EvalReport,
    EvalReportV1,
    EvolutionRunReport,
    RoundRecord,
    SplitMetrics,
    parse_eval_report_json,
)
from yasa_agent.eval.reporting import (
    render_eval_html,
    render_eval_markdown,
    render_evolution_html,
    render_evolution_markdown,
    render_upstream_leads_markdown,
    sanitize_eval_report,
    sanitize_evolution_report,
    sanitize_experiment_value,
    write_eval_reports,
    write_evolution_reports,
)
from yasa_agent.report import ReportWriteError

USAGE = dict(tokens_by_tier={"fast": 18}, cache_hits=2, cache_misses=1, usage_status="actual")
ROOT = dict(
    **USAGE,
    run_id="trial",
    created_at="2026-12-26T16:00:00+08:00",
    app_version="test",
    yasa_version="mock",
    dataset_name="offline",
    dataset_fingerprint="dataset",
    config_fingerprint="config",
    run_status="COMPLETED",
    total_tokens=18,
    total_llm_calls=1,
    warnings=[],
)


def example_eval() -> EvalReport:
    metrics = SplitMetrics(
        **USAGE,
        total_cases=4,
        tp=2,
        fn=1,
        tn_patched=2,
        post_patch_fp=1,
        eval_error_count=1,
        budget_skipped_count=0,
        recall=2 / 3,
        precision=2 / 3,
        post_patch_fp_elimination_rate=2 / 3,
        f1=2 / 3,
        total_tokens=18,
        llm_calls_used=1,
    )
    baseline = BaselineResult(
        **USAGE,
        baseline="yasa_agent_round_0",
        rule_bundle_hash="before",
        playbook_hashes={"critic": "hash"},
        train=metrics,
        holdout=metrics.model_copy(update={"f1": 0.5}),
        overall=metrics,
        case_outcomes=[
            dict(
                case_id="train-A",
                split="train",
                cwe_tag="example",
                pre_patch_status="FN",
                post_patch_status="TN_PATCHED",
                pre_run_status="COMPLETED",
                post_run_status="COMPLETED",
                matched_pre_finding_ids=[],
                matched_post_finding_ids=[],
                tokens_used=18,
                cache_hits=2,
                notes=["diagnostic"],
            )
        ],
        total_tokens=18,
        llm_calls_used=1,
    )
    return EvalReport(**ROOT, baselines=[baseline])


def example_evolution() -> EvolutionRunReport:
    initial = BaselineResultV1.model_validate(
        example_eval().baselines[0].model_dump(exclude_unset=True)
    )
    record = RoundRecord(
        **USAGE,
        round_index=1,
        attributions=[
            dict(
                case_id="train-A",
                failure_type="FN",
                category="PLAYBOOK_MISJUDGMENT",
                confidence=0.75,
                summary="omitted context",
                suggested_target_artifact=None,
                suggested_symbol_or_hint=None,
                deterministic=True,
            )
        ],
        candidate_patch=dict(
            target_rel_path="artifacts/playbooks/sample.md",
            patch_kind="playbook_md",
            rationale="adapt instructions",
            new_content="new",
            unified_diff="-old\n+new\n",
        ),
        decision="ACCEPTED",
        decision_reason="passed",
        committed=False,
        before_rule_hash="before",
        after_rule_hash="before",
        before_playbook_hashes=initial.playbook_hashes,
        after_playbook_hashes=initial.playbook_hashes,
        train_metrics=initial.train.model_copy(update={"f1": 0.8}),
        holdout_metrics=initial.holdout,
        tokens_used=18,
        llm_calls_used=1,
    )
    rejected = record.model_copy(
        update=dict(
            round_index=2,
            decision="REJECTED_PRECHECK",
            decision_reason="invalid",
            train_metrics=None,
            holdout_metrics=None,
        )
    )
    return EvolutionRunReport(
        **ROOT,
        dry_run=True,
        stop_reason="DRY_RUN_COMPLETE",
        initial_baseline=initial,
        final_baseline=initial,
        rounds=[
            record,
            rejected,
            rejected.model_copy(
                update=dict(round_index=3, decision="NO_CANDIDATE", candidate_patch=None)
            ),
        ],
        upstream_leads=[
            dict(
                lead_id="lead-A",
                case_id="train-A",
                cwe_tag="example",
                yasa_version=None,
                gap_type="parser",
                summary="missing node",
                repro_notes="repro",
            )
        ],
    )


def test_eval_export(tmp_path: Path) -> None:
    report = example_eval()
    paths = write_eval_reports(report, tmp_path)
    assert paths.run_dir == tmp_path / report.run_id
    assert set(paths.run_dir.iterdir()) == {paths.json_path, paths.markdown_path, paths.html_path}
    assert {p.name for p in paths.run_dir.iterdir()} == {
        "eval_report.json",
        "eval_report.md",
        "eval_report.html",
    }
    assert EvalReport.model_validate_json(paths.json_path.read_bytes()) == report
    assert json.loads(paths.json_path.read_bytes())["created_at"] == "2026-12-26T08:00:00Z"
    assert paths.markdown_path.read_text() == render_eval_markdown(report)
    assert paths.html_path.read_text() == render_eval_html(report)
    for path in (paths.markdown_path, paths.html_path):
        for term in ("1.1", "Recall", "F1", "Token", "diagnostic"):
            assert term in path.read_text()


@pytest.mark.parametrize("version", ["1.0", "1.0-draft", "1.1", "1.1-draft"])
def test_eval_redaction_preserves_version(version: str, tmp_path: Path) -> None:
    data = example_eval().model_dump(exclude_unset=True)
    data["schema_version"] = version
    outcome = data["baselines"][0]["case_outcomes"][0]
    outcome["notes"] = ["sk-first"]
    if version.startswith("1.1"):
        data["baselines"][0]["baseline"] = "yasa_agent_locator"
        outcome["language"] = "typescript"
    report = parse_eval_report_json(data)
    clean = sanitize_eval_report(report)
    assert type(clean) is (EvalReportV1 if version.startswith("1.0") else EvalReport)
    assert clean.schema_version == version
    assert clean.baselines[0].case_outcomes[0].notes == ["[REDACTED]"]
    assert clean.baselines[0].case_outcomes[0].model_dump() == outcome | {"notes": ["[REDACTED]"]}
    assert report.baselines[0].case_outcomes[0].notes == ["sk-first"]
    assert (
        parse_eval_report_json(write_eval_reports(report, tmp_path).json_path.read_bytes()) == clean
    )


def test_evolution_export(tmp_path: Path) -> None:
    report = example_evolution()
    paths = write_evolution_reports(report, tmp_path)
    assert paths.run_dir == tmp_path / report.run_id
    assert {p.name for p in paths.run_dir.iterdir()} == {
        "evolution_report.json",
        "evolution_report.md",
        "evolution_report.html",
        "yasa_engine_leads.md",
        "round_1",
        "round_2",
        "round_3",
    }
    assert paths.round_dirs == [paths.run_dir / f"round_{i}" for i in range(1, 4)]
    assert EvolutionRunReport.model_validate_json(paths.json_path.read_bytes()) == report
    for folder, record in zip(paths.round_dirs, report.rounds, strict=True):
        ledger = json.loads((folder / "round.json").read_bytes())
        assert ledger.pop("baseline_train_metrics") == report.initial_baseline.train.model_dump()
        assert (
            ledger.pop("baseline_holdout_metrics") == report.initial_baseline.holdout.model_dump()
        )
        assert RoundRecord.model_validate(ledger) == record
        diff = folder / "candidate.diff"
        if record.candidate_patch:
            assert diff.read_text() == record.candidate_patch.unified_diff
        else:
            assert not diff.exists()
    assert paths.markdown_path.read_text() == render_evolution_markdown(report)
    assert paths.html_path.read_text() == render_evolution_html(report)
    assert paths.leads_path.read_text() == render_upstream_leads_markdown(report.upstream_leads)
    for path in (paths.markdown_path, paths.html_path):
        for term in ("1.0", "REJECTED_PRECHECK", "缺失", "omitted context", "missing node"):
            assert term in path.read_text()


def test_only_committed_metrics_become_the_next_baseline(tmp_path: Path) -> None:
    report = example_evolution()
    report.dry_run = False
    report.stop_reason = "MAX_ROUNDS_REACHED"
    accepted = report.rounds[0]
    accepted.committed = True
    report.final_baseline = report.initial_baseline.model_copy(
        update={"train": accepted.train_metrics, "holdout": accepted.holdout_metrics}
    )
    paths = write_evolution_reports(report, tmp_path)
    for folder in paths.round_dirs[1:]:
        ledger = json.loads((folder / "round.json").read_bytes())
        assert ledger["baseline_train_metrics"] == accepted.train_metrics.model_dump()
        assert ledger["train_metrics"] is ledger["holdout_metrics"] is None


@pytest.mark.parametrize("status", ["CONFIG_ERROR", "ABORTED_ERROR"])
def test_startup_failure(tmp_path: Path, status: str) -> None:
    data = ROOT | dict(
        run_status=status,
        warnings=["unavailable"],
        dataset_name=None,
        yasa_version=None,
        dataset_fingerprint=None,
        config_fingerprint=None,
    )
    report = EvalReport(**data, baselines=[])
    evaluation = write_eval_reports(report, tmp_path / "eval")
    assert EvalReport.model_validate_json(evaluation.json_path.read_bytes()) == report
    evolution = EvolutionRunReport(
        **data, stop_reason=status, dry_run=False, rounds=[], upstream_leads=[]
    )
    paths = write_evolution_reports(evolution, tmp_path / "evolve")
    assert EvolutionRunReport.model_validate_json(paths.json_path.read_bytes()) == evolution
    assert paths.round_dirs == []
    assert "暂无" in paths.leads_path.read_text()
    for item in (evaluation, paths):
        assert "<svg" not in item.html_path.read_text()
        for path in (item.markdown_path, item.html_path):
            assert all(t in path.read_text() for t in [status, "unavailable", "基线不可用"])


def test_markdown_fences_and_untrusted_inline_text() -> None:
    text = "before\n`````\n<script>alert(1)</script>"
    escaped = "\n``````\nbefore\n`````\n&lt;script&gt;alert(1)&lt;/script&gt;\n``````\n"
    report = example_eval()
    report.baselines[0].case_outcomes[0].notes = [text]
    report.dataset_name = "a\n# forged\n![alt](file.png)"
    assert escaped in render_eval_markdown(report)
    assert "\n# forged" not in render_eval_markdown(report)
    assert "![alt]" not in render_eval_markdown(report)
    evolution = example_evolution()
    evolution.rounds[0].candidate_patch.unified_diff = text
    evolution.upstream_leads[0].repro_notes = text
    assert render_evolution_markdown(evolution).count(escaped) >= 2
    assert escaped in render_upstream_leads_markdown(evolution.upstream_leads)


def test_recursive_redaction_preserves_colliding_keys_and_hides_exception() -> None:
    raw = {"sk-first": ["a"], "sk-second": ["b"], "headers": {"X-Api-Key": ["opaque"]}}
    result = sanitize_experiment_value([raw, ValueError("Authorization: Bearer auth123")])
    assert list(result[0].values())[:2] == [["a"], ["b"]]
    assert result[1] == "[REDACTED]"
    assert "opaque" not in str(result) and "sk-" not in str(result)
    assert raw["sk-first"] == ["a"]


def test_redaction_precedes_staging_and_preserves_models(tmp_path: Path, monkeypatch) -> None:
    secret = "private-parameter"
    extra = ("private", secret, "")
    payload = (
        "Authorization: Bearer auth.token+123=\napi_key='quoted credential'\n"
        "sk-mock-key\nprivate-parameter"
    )
    forbidden = (
        secret,
        "auth.token",
        "quoted credential",
        "sk-mock-key",
        "api_key",
        "Authorization",
        "header-secret",
        "private",
        "sk-map-key",
    )
    staged = {}
    replace = os.replace

    def check(source, target):
        assert Path(source).parent == target.parent
        text = Path(source).read_text()
        assert all(value not in text for value in forbidden)
        staged[target] = text
        replace(source, target)

    monkeypatch.setattr(os, "replace", check)
    report = example_eval()
    report.warnings = [payload]
    report.baselines[0].case_outcomes[0].notes = [payload]
    report.baselines[0].playbook_hashes = {"Authorization": "header-secret", "sk-map-key": secret}
    report.tokens_by_tier = {secret: 12, "api_key": 6}
    before = report.model_dump_json()
    evaluation = write_eval_reports(report, tmp_path / "eval", extra_secrets=extra)
    assert report.model_dump_json() == before
    assert EvalReport.model_validate_json(staged[evaluation.json_path]) == sanitize_eval_report(
        report, extra_secrets=extra
    )
    assert list(json.loads(staged[evaluation.json_path])["tokens_by_tier"].values()) == [12, 6]
    assert render_eval_html(report, extra_secrets=extra) == staged[evaluation.html_path]
    assert render_eval_markdown(report, extra_secrets=extra) == staged[evaluation.markdown_path]
    evolution = example_evolution()
    evolution.warnings = [payload]
    for record in evolution.rounds:
        record.decision_reason = payload
        record.before_playbook_hashes = {"sk-map-key": secret}
        if record.candidate_patch:
            record.candidate_patch.new_content = payload
            record.candidate_patch.unified_diff = "+" + payload
    evolution.upstream_leads[0].repro_notes = payload
    original = evolution.model_dump_json()
    paths = write_evolution_reports(evolution, tmp_path / "evolve", extra_secrets=extra)
    assert evolution.model_dump_json() == original
    cleaned = sanitize_evolution_report(evolution, extra_secrets=extra)
    assert EvolutionRunReport.model_validate_json(staged[paths.json_path]) == cleaned
    assert render_evolution_html(evolution, extra_secrets=extra) == staged[paths.html_path]
    assert render_evolution_markdown(evolution, extra_secrets=extra) == staged[paths.markdown_path]
    assert (
        render_upstream_leads_markdown(evolution.upstream_leads, extra_secrets=extra)
        == staged[paths.leads_path]
    )
    assert len(staged) == 12
    for path, text in staged.items():
        assert "REDACTED" in text
        assert path.read_text() == text


def test_validation_failure_publishes_nothing(tmp_path: Path) -> None:
    report = example_eval()
    report.baselines[0].train.f1 = float("nan")
    with pytest.raises(ReportWriteError, match="COMPLETED"):
        write_eval_reports(report, tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("run_id", ["", ".", "..", "../other", "/tmp/other", r"..\other"])
def test_invalid_run_path(tmp_path: Path, run_id: str) -> None:
    report = example_eval()
    report.run_id = run_id
    with pytest.raises(ReportWriteError, match="COMPLETED"):
        write_eval_reports(report, tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("kind", ["directory", "link", "broken", "parent", "occupied"])
def test_reject_conflicts(tmp_path: Path, kind: str) -> None:
    report = example_eval()
    report.run_status = "PARTIAL"
    original = tmp_path / "private-path"
    original.write_text("unchanged")
    run_dir = tmp_path / report.run_id
    if kind == "parent":
        run_dir.symlink_to(tmp_path, target_is_directory=True)
    elif kind == "occupied":
        run_dir.write_text("occupied")
    elif kind == "directory":
        run_dir.mkdir()
        (run_dir / "prior.txt").write_text("unchanged")
    elif kind == "link":
        run_dir.symlink_to(original)
    else:
        run_dir.symlink_to(tmp_path / "missing")
    with pytest.raises(ReportWriteError, match="PARTIAL") as exc:
        write_eval_reports(report, tmp_path)
    assert "private-path" not in str(exc.value)
    assert original.read_text() == "unchanged"
    assert not (run_dir / "eval_report.json").exists()
    if kind == "directory":
        assert (run_dir / "prior.txt").read_text() == "unchanged"
    elif kind == "occupied":
        assert run_dir.read_text() == "occupied"


@pytest.mark.parametrize(
    "name",
    [
        "evolution_report.md",
        "evolution_report.html",
        "yasa_engine_leads.md",
        "round.json",
        "candidate.diff",
    ],
)
def test_partial_visibility(tmp_path: Path, monkeypatch, name: str) -> None:
    prior = tmp_path / "0123456789abcdef"
    prior.mkdir()
    (prior / "evolution_report.json").write_text("prior", encoding="utf-8")

    report = example_evolution()
    report.run_status = report.stop_reason = "ABORTED_ERROR"
    replace = os.replace

    def fail(source, target):
        if target.name == name:
            raise OSError("secret-diagnostic")
        replace(source, target)

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(ReportWriteError, match="ABORTED_ERROR") as exc:
        write_evolution_reports(report, tmp_path)
    error = str(exc.value)
    assert (
        name in error and "evolution_report.json" not in error and "secret-diagnostic" not in error
    )
    root = tmp_path / report.run_id
    assert not (root / "evolution_report.json").exists()
    assert not list(root.rglob(name))
    assert not list(root.rglob("tmp*"))
    assert (prior / "evolution_report.json").read_text(encoding="utf-8") == "prior"


def test_staging_failure(tmp_path: Path, monkeypatch) -> None:
    def fail(**kwargs):
        raise OSError("private-path")

    monkeypatch.setattr(reporting, "NamedTemporaryFile", fail)
    with pytest.raises(ReportWriteError, match="COMPLETED") as exc:
        write_eval_reports(example_eval(), tmp_path)
    assert "private-path" not in str(exc.value)
    assert not list((tmp_path / "trial").iterdir())
