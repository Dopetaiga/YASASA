"""Tests for gatekeeper decision rules and single-writer commit fault injection."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from yasa_agent.eval.models import ArtifactPatch, BaselineResult, SplitMetrics
from yasa_agent.rsi.gatekeeper import (
    CommitAbortError,
    commit_accepted_patch,
    evaluate_gate_decision,
)
from yasa_agent.rsi.patcher import snapshot_mutable_artifacts

REPO_ROOT = Path(__file__).resolve().parent.parent


def _metrics(*, f1: float, fp: int = 0, errors: int = 0, skipped: int = 0) -> SplitMetrics:
    return SplitMetrics(
        total_cases=2,
        tp=1,
        fn=0 if f1 == 1.0 else 1,
        tn_patched=2 - fp,
        post_patch_fp=fp,
        eval_error_count=errors,
        budget_skipped_count=skipped,
        recall=f1,
        precision=1.0 if fp == 0 else 0.5,
        post_patch_fp_elimination_rate=1.0 if fp == 0 else 0.5,
        f1=f1,
        total_tokens=0,
        llm_calls_used=0,
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
    )


def _baseline(
    train_f1: float,
    holdout_f1: float,
    *,
    holdout_fp: int = 0,
    train_err: int = 0,
) -> BaselineResult:
    tr = _metrics(f1=train_f1, errors=train_err)
    ho = _metrics(f1=holdout_f1, fp=holdout_fp)
    return BaselineResult(
        baseline="yasa_agent_round_0",
        rule_bundle_hash="h",
        playbook_hashes={},
        train=tr,
        holdout=ho,
        overall=tr,
        case_outcomes=[],
        total_tokens=0,
        llm_calls_used=0,
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
    )


def _copy_work(tmp_path: Path) -> Path:
    work = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")
    return work


def _valid_rule_patch(work: Path) -> ArtifactPatch:
    target = "artifacts/rules/python_mvp_cwe.json"
    rules = json.loads((work / target).read_text(encoding="utf-8"))
    rules[0]["sinks"]["FuncCallTaintSink"].append(
        {"fsig": "shell_exec_tool", "args": [0], "attribute": "CWE-78:CommandInjection"}
    )
    return ArtifactPatch(
        target_rel_path=target,
        patch_kind="rule_json",
        rationale="Add shell_exec_tool",
        new_content=json.dumps(rules, indent=2) + "\n",
        unified_diff="--- a\n+++ b\n",
    )


def test_gatekeeper_accepts_improvement_and_rejects_holdout_overfitting() -> None:
    base = _baseline(0.6, 0.7)
    assert evaluate_gate_decision(base, _baseline(0.8, 0.7))[0] == "ACCEPTED"
    assert evaluate_gate_decision(base, _baseline(0.8, 0.85))[0] == "ACCEPTED"
    assert evaluate_gate_decision(base, _baseline(0.6, 0.8))[0] == "ROLLED_BACK"
    assert evaluate_gate_decision(base, _baseline(0.8, 0.65))[0] == "ROLLED_BACK"
    assert evaluate_gate_decision(base, _baseline(0.8, 0.7, holdout_fp=1))[0] == "ROLLED_BACK"
    assert evaluate_gate_decision(base, _baseline(0.8, 0.7, train_err=1))[0] == "ROLLED_BACK"
    assert (
        evaluate_gate_decision(base, _baseline(0.8, 0.7), budget_tripped=True)[0] == "ROLLED_BACK"
    )


def test_commit_fault_injection_concurrent_conflict_replace_error_and_readback_mismatch(
    tmp_path: Path,
) -> None:
    # 1. Concurrent external modification -> CommitAbortError (replaced=False), preserved!
    work1 = _copy_work(tmp_path / "c1")
    snap1 = snapshot_mutable_artifacts(work1)
    patch1 = _valid_rule_patch(work1)
    live_file = work1 / patch1.target_rel_path
    live_file.write_text('[{"checkerIds": ["external_edit"]}]\n', encoding="utf-8")

    with pytest.raises(CommitAbortError) as exc1:
        commit_accepted_patch(patch1, snapshot=snap1)
    assert exc1.value.replaced is False
    assert "Concurrent external modification" in exc1.value.detail
    assert "external_edit" in live_file.read_text(encoding="utf-8")

    # 2. Post-check symlink swap -> CommitAbortError (replaced=False)
    work2 = _copy_work(tmp_path / "c2")
    snap2 = snapshot_mutable_artifacts(work2)
    patch2 = _valid_rule_patch(work2)
    target2 = work2 / patch2.target_rel_path
    outside = tmp_path / "ext.json"
    outside.write_bytes(target2.read_bytes())
    target2.unlink()
    os.symlink(outside, target2)

    with pytest.raises(CommitAbortError) as exc2:
        commit_accepted_patch(patch2, snapshot=snap2)
    assert exc2.value.replaced is False

    # 3. os.replace failure -> CommitAbortError (replaced=False)
    work3 = _copy_work(tmp_path / "c3")
    snap3 = snapshot_mutable_artifacts(work3)
    patch3 = _valid_rule_patch(work3)

    def broken_replace(_src: str | os.PathLike[str], _dst: str | os.PathLike[str]) -> None:
        raise OSError("disk full")

    with pytest.raises(CommitAbortError) as exc3:
        commit_accepted_patch(patch3, snapshot=snap3, replace_fn=broken_replace)
    assert exc3.value.replaced is False
    assert exc3.value.stage == "os_replace"

    # 4. Post-commit readback mismatch -> CommitAbortError (replaced=True)
    work4 = _copy_work(tmp_path / "c4")
    snap4 = snapshot_mutable_artifacts(work4)
    patch4 = _valid_rule_patch(work4)

    with pytest.raises(CommitAbortError) as exc4:
        commit_accepted_patch(patch4, snapshot=snap4, read_back_fn=lambda _p: b"corrupted")
    assert exc4.value.replaced is True
    assert exc4.value.stage == "post_commit_verify"
