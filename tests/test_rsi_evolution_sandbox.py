"""Unit tests for TrainOnlyEvolutionSandbox physical Holdout isolation and cleanup."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.languages import PYTHON_PROFILE
from yasa_agent.rsi.agent_patcher import TrainOnlyEvolutionSandbox
from yasa_agent.rsi.attribution import HoldoutLeakageError
from yasa_agent.rsi.patcher import snapshot_mutable_artifacts

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_manifest_and_cases(tmp_path: Path, *, overlap_holdout: bool = False) -> Path:
    train_pre = tmp_path / "train_pre" / "app"
    train_post = tmp_path / "train_post" / "app"
    hold_pre = tmp_path / "hold_pre" / "app"
    hold_post = tmp_path / "hold_post" / "app"
    for d in (train_pre, train_post, hold_pre, hold_post):
        d.mkdir(parents=True)

    (train_pre / "helper.py").write_text(
        "def run_task(ctx, user_cmd):\n    return exec_wrap(ctx, user_cmd)\n",
        encoding="utf-8",
    )
    (train_post / "helper.py").write_text(
        "def run_task(ctx, user_cmd):\n    return 'safe'\n",
        encoding="utf-8",
    )
    (tmp_path / "train_pre" / ".env").write_text("SECRET=TrainEnvLeak999\n", encoding="utf-8")
    (tmp_path / "train_pre" / "link.py").symlink_to(Path("app") / "helper.py")
    (hold_pre / "secret_holdout.py").write_text("HOLDOUT_SENTINEL = 'NoAccess'\n", encoding="utf-8")
    (hold_post / "secret_holdout.py").write_text("HOLDOUT_SENTINEL = 'Safe'\n", encoding="utf-8")

    cases = [
        {
            "case_id": "t1",
            "split": "train",
            "cwe_tag": "CWE-78:CommandInjection",
            "source_kind": "local_dir",
            "pre_patch_ref": "train_pre",
            "post_patch_ref": "train_post",
            "target_file": "app/helper.py",
            "target_lines": [1, 2],
        },
        {
            "case_id": "h1",
            "split": "holdout",
            "cwe_tag": "CWE-78:CommandInjection",
            "source_kind": "local_dir",
            "pre_patch_ref": "train_pre" if overlap_holdout else "hold_pre",
            "post_patch_ref": "hold_post",
            "target_file": "app/secret_holdout.py",
            "target_lines": [1, 1],
        },
    ]
    mpath = tmp_path / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump({"dataset_name": "sb_test", "cases": cases}),
        encoding="utf-8",
    )
    return mpath


def test_train_only_sandbox_isolates_holdout_env_symlinks_and_cleans_temp(tmp_path: Path) -> None:
    bench = load_benchmark_manifest(_build_manifest_and_cases(tmp_path))
    snap = snapshot_mutable_artifacts(REPO_ROOT)

    staging_dirs: list[Path] = []
    with TrainOnlyEvolutionSandbox(
        bench, bench.train_cases, snap, profile=PYTHON_PROFILE
    ) as sandbox:
        assert sandbox.mounted_case_ids == ("t1",)
        for versions in sandbox._case_sandboxes.values():
            for sb in versions.values():
                staging_dirs.append(sb.staging_dir)

        # Allowed train file & diff work cleanly
        list_obs = sandbox.execute_readonly(
            step_index=1,
            tool_call_id="c1",
            tool_name="list_train_case_files",
            arguments={"case_id": "t1", "version": "pre"},
        )
        list_data = json.loads(list_obs.observation_json)
        assert list_data["ok"] is True
        assert list_data["files"] == ["app/helper.py"]

        diff_obs = sandbox.execute_readonly(
            step_index=1,
            tool_call_id="c2",
            tool_name="read_train_case_diff",
            arguments={"case_id": "t1", "file_path": "app/helper.py"},
        )
        assert "exec_wrap" in diff_obs.observation_json

        # Holdout case, .env, symlink, and src/ are ALL denied
        for tool_name, args in (
            ("list_train_case_files", {"case_id": "h1", "version": "pre"}),
            ("read_train_case_file", {"case_id": "t1", "version": "pre", "file_path": ".env"}),
            ("read_train_case_file", {"case_id": "t1", "version": "pre", "file_path": "link.py"}),
            ("read_artifact_file", {"rel_path": "src/yasa_agent/cli.py"}),
        ):
            denied = sandbox.execute_readonly(
                step_index=2, tool_call_id="d", tool_name=tool_name, arguments=args
            )
            data = json.loads(denied.observation_json)
            assert data["ok"] is False
            assert data["status_code"] == "DENIED_POLICY"
            assert "TrainEnvLeak999" not in denied.observation_json
            assert "NoAccess" not in denied.observation_json

    # ExitStack cleaned up all temporary staging dirs!
    assert staging_dirs
    assert all(not d.exists() for d in staging_dirs)


def test_train_only_sandbox_rejects_holdout_case_and_source_overlap(tmp_path: Path) -> None:
    bench_ok = load_benchmark_manifest(_build_manifest_and_cases(tmp_path / "a"))
    snap = snapshot_mutable_artifacts(REPO_ROOT)
    with pytest.raises(HoldoutLeakageError):
        TrainOnlyEvolutionSandbox(bench_ok, bench_ok.holdout_cases, snap)

    bench_overlap = load_benchmark_manifest(
        _build_manifest_and_cases(tmp_path / "b", overlap_holdout=True)
    )
    with pytest.raises(HoldoutLeakageError):
        TrainOnlyEvolutionSandbox(bench_overlap, bench_overlap.train_cases, snap)
