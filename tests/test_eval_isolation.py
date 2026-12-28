"""Tests for read-only local and git_commit snapshot isolation and cleanup."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from yasa_agent.eval.dataset import DatasetConfigError, export_case_snapshots
from yasa_agent.eval.models import CvePairCase
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
OFFLINE_DIR = REPO_ROOT / "benchmarks" / "offline_mvp_pairs"


def _init_local_git_pair(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True)
    git = shutil.which("git")
    assert git is not None
    env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "PATH": "/usr/bin:/bin",
    }

    def run_git(*args: str) -> str:
        res = subprocess.run(
            [git, "-C", str(repo), *args],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()

    run_git("init", "-b", "main")
    (repo / "app").mkdir()
    (repo / "app" / "helper.py").write_text(
        "import os\ndef run(x):\n    return os.system(x)\n", encoding="utf-8"
    )
    run_git("add", ".")
    run_git("commit", "-m", "pre-patch")
    pre_sha = run_git("rev-parse", "HEAD")

    (repo / "app" / "helper.py").write_text("def run(x):\n    return 'safe'\n", encoding="utf-8")
    run_git("add", ".")
    run_git("commit", "-m", "post-patch")
    post_sha = run_git("rev-parse", "HEAD")
    return pre_sha, post_sha


def test_local_dir_export_creates_isolated_copy_and_cleans_up(tmp_path: Path) -> None:
    case = CvePairCase(
        case_id="train-cwe78-os-system",
        split="train",
        cwe_tag="CWE-78:CommandInjection",
        source_kind="local_dir",
        pre_patch_ref="cases/train-cwe78-os-system/pre",
        post_patch_ref="cases/train-cwe78-os-system/post",
        target_file="app/helper.py",
        target_lines=(4, 6),
    )
    pre_src = OFFLINE_DIR / "cases" / "train-cwe78-os-system" / "pre"
    before = compute_directory_fingerprint(pre_src)

    with export_case_snapshots(case, manifest_dir=OFFLINE_DIR) as snap:
        assert (snap.pre_dir / "app" / "helper.py").is_file()
        assert (snap.post_dir / "app" / "helper.py").is_file()
        # Mutating exported snapshot never mutates original sample
        (snap.pre_dir / "app" / "helper.py").write_text("# mutated\n", encoding="utf-8")
        tmp_root = snap.root_tmp_dir

    assert not tmp_root.exists()
    assert compute_directory_fingerprint(pre_src) == before


def test_git_commit_readonly_export_leaves_source_repo_and_git_untouched(tmp_path: Path) -> None:
    repo = tmp_path / "git_mirror"
    pre_sha, post_sha = _init_local_git_pair(repo)
    before = compute_directory_fingerprint(repo)

    case = CvePairCase(
        case_id="git-case-1",
        split="train",
        cwe_tag="CWE-78:CommandInjection",
        source_kind="git_commit",
        repo_url=str(repo),
        pre_patch_ref=pre_sha,
        post_patch_ref=post_sha,
        target_file="app/helper.py",
        target_lines=(2, 3),
    )

    with export_case_snapshots(case, manifest_dir=tmp_path, offline=True) as snap:
        pre_text = (snap.pre_dir / "app" / "helper.py").read_text(encoding="utf-8")
        post_text = (snap.post_dir / "app" / "helper.py").read_text(encoding="utf-8")
        assert "os.system" in pre_text
        assert "'safe'" in post_text
        tmp_root = snap.root_tmp_dir

    assert not tmp_root.exists()
    assert not (repo / "logs").exists()
    assert compute_directory_fingerprint(repo) == before


def test_git_commit_offline_forbids_remote_url_and_missing_git_or_object(tmp_path: Path) -> None:
    remote_case = CvePairCase(
        case_id="remote-1",
        split="train",
        cwe_tag="CWE-78:CommandInjection",
        source_kind="git_commit",
        repo_url="https://github.com/example/repo.git",
        pre_patch_ref="abc123",
        post_patch_ref="def456",
        target_file="app/helper.py",
        target_lines=(1, 2),
    )
    with pytest.raises(DatasetConfigError, match="Offline mode forbids remote"):
        export_case_snapshots(remote_case, manifest_dir=tmp_path, offline=True)

    repo = tmp_path / "git_mirror"
    pre_sha, _ = _init_local_git_pair(repo)

    missing_git_case = CvePairCase(
        case_id="missing-git",
        split="train",
        cwe_tag="CWE-78:CommandInjection",
        source_kind="git_commit",
        repo_url=str(repo),
        pre_patch_ref=pre_sha,
        post_patch_ref=pre_sha,
        target_file="app/helper.py",
        target_lines=(1, 2),
    )
    with pytest.raises(DatasetConfigError, match="git"):
        export_case_snapshots(
            missing_git_case, manifest_dir=tmp_path, offline=True, git_bin="nonexistent_git_bin_xyz"
        )

    missing_obj_case = CvePairCase(
        case_id="missing-obj",
        split="train",
        cwe_tag="CWE-78:CommandInjection",
        source_kind="git_commit",
        repo_url=str(repo),
        pre_patch_ref=pre_sha,
        post_patch_ref="deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        target_file="app/helper.py",
        target_lines=(1, 2),
    )
    with pytest.raises(DatasetConfigError, match="git archive failed"):
        export_case_snapshots(missing_obj_case, manifest_dir=tmp_path, offline=True)
