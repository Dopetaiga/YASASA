"""Tests for immutable-core path whitelist, raw-byte snapshots, candidate copy & precheck."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from yasa_agent.eval.models import ArtifactPatch
from yasa_agent.rsi.patcher import (
    ImmutableCoreViolationError,
    apply_and_precheck_candidate,
    create_candidate_workspace,
    snapshot_mutable_artifacts,
    validate_mutable_artifact_path,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _copy_artifacts_repo(tmp_path: Path) -> Path:
    work = tmp_path / "work_repo"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")
    return work


@pytest.mark.parametrize(
    ("bad_path", "kind"),
    [
        ("src/yasa_agent/pipeline/state_machine.py", "rule_json"),
        ("../pyproject.toml", "rule_json"),
        ("/etc/passwd", "rule_json"),
        ("artifacts/rules/nested/extra.json", "rule_json"),
        ("artifacts/rules/not_json.md", "rule_json"),
        ("artifacts/playbooks/not_md.json", "playbook_md"),
        ("artifacts/rules/../../src/cli.py", "rule_json"),
    ],
)
def test_path_whitelist_blocks_immutable_core_and_traversal(
    tmp_path: Path, bad_path: str, kind: str
) -> None:
    work = _copy_artifacts_repo(tmp_path)
    with pytest.raises(ImmutableCoreViolationError):
        validate_mutable_artifact_path(bad_path, kind, repo_root=work)  # type: ignore[arg-type]


def test_path_whitelist_rejects_symlinks_and_non_regular_files(tmp_path: Path) -> None:
    work = _copy_artifacts_repo(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text("[]", encoding="utf-8")

    os.symlink(outside, work / "artifacts" / "rules" / "link.json")
    with pytest.raises(ImmutableCoreViolationError, match="Symlink"):
        validate_mutable_artifact_path("artifacts/rules/link.json", "rule_json", repo_root=work)

    # Non-regular directory named like a json file
    (work / "artifacts" / "rules" / "dir.json").mkdir()
    with pytest.raises(ImmutableCoreViolationError, match="regular file"):
        validate_mutable_artifact_path("artifacts/rules/dir.json", "rule_json", repo_root=work)

    # Controlled new file inside valid subdir is allowed
    new_path = validate_mutable_artifact_path(
        "artifacts/rules/extra_rules.json", "rule_json", repo_root=work
    )
    assert new_path == (work / "artifacts" / "rules" / "extra_rules.json").resolve()


def test_candidate_workspace_physical_copy_no_hardlink_and_precheck_rejection(
    tmp_path: Path,
) -> None:
    work = _copy_artifacts_repo(tmp_path)
    snap = snapshot_mutable_artifacts(work)
    orig_rule = work / "artifacts" / "rules" / "python_mvp_cwe.json"
    orig_stat = os.lstat(orig_rule)

    with create_candidate_workspace(snap) as ws:
        copied = ws.temp_root / "artifacts" / "rules" / "python_mvp_cwe.json"
        assert copied.is_file()
        assert os.lstat(copied).st_ino != orig_stat.st_ino  # Physical copy, never hardlink

        # 1. Invalid JSON rule rejected at precheck
        bad_rule = ArtifactPatch(
            target_rel_path="artifacts/rules/python_mvp_cwe.json",
            patch_kind="rule_json",
            rationale="Broken",
            new_content=json.dumps([{"sinks": {}}]),
            unified_diff="---",
        )
        ok, reason, _rh, _ph = apply_and_precheck_candidate(ws, bad_rule, repo_root=work)
        assert ok is False
        assert "checkerIds" in reason

        # 2. Playbook removing defensive boundary rejected at precheck
        bad_pb = ArtifactPatch(
            target_rel_path="artifacts/playbooks/critic_v1.md",
            patch_kind="playbook_md",
            rationale="Unsafe",
            new_content="# Stripped playbook without required defensive guardrails",
            unified_diff="---",
        )
        ok2, reason2, _, _ = apply_and_precheck_candidate(ws, bad_pb, repo_root=work)
        assert ok2 is False
        assert "先证伪" in reason2

    # Original artifact untouched in bytes, inode, mtime, mode
    after_stat = os.lstat(orig_rule)
    assert after_stat.st_ino == orig_stat.st_ino
    assert after_stat.st_mtime_ns == orig_stat.st_mtime_ns
    assert after_stat.st_mode == orig_stat.st_mode
