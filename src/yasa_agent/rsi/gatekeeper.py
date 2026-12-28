"""Train+Holdout regression gatekeeper and single-writer os.replace commit with verification."""

from __future__ import annotations

import os
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path

from ..artifacts import DEFAULT_PLAYBOOK_RELATIVE_PATHS, load_playbooks, load_rule_bundle
from ..eval.models import ArtifactPatch, BaselineResult, GateDecision
from .patcher import (
    ArtifactsSnapshot,
    ImmutableCoreViolationError,
    sha256_bytes,
    validate_mutable_artifact_path,
)

ReplaceFn = Callable[[str | os.PathLike[str], str | os.PathLike[str]], None]
ReadBackFn = Callable[[Path], bytes]


class CommitAbortError(RuntimeError):
    """Non-continuable commit failure: preserves exact diagnostics and replacement status."""

    def __init__(
        self,
        detail: str,
        *,
        stage: str,
        target_path: str,
        replaced: bool,
        expected_sha256: str | None = None,
        actual_sha256: str | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.stage = stage
        self.target_path = target_path
        self.replaced = replaced
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256


def evaluate_gate_decision(
    baseline: BaselineResult,
    candidate: BaselineResult,
    *,
    budget_tripped: bool = False,
) -> tuple[GateDecision, str]:
    """Enforce Train strict F1 improvement, Holdout zero regression, and non-increasing errors."""
    if (
        budget_tripped
        or candidate.train.budget_skipped_count > 0
        or candidate.holdout.budget_skipped_count > 0
    ):
        return "ROLLED_BACK", "budget_skipped_or_tripped"

    if candidate.train.eval_error_count > baseline.train.eval_error_count:
        return "ROLLED_BACK", "train_error_count_increased"

    if candidate.holdout.eval_error_count > baseline.holdout.eval_error_count:
        return "ROLLED_BACK", "holdout_error_count_increased"

    if candidate.holdout.f1 < baseline.holdout.f1:
        return "ROLLED_BACK", "holdout_f1_regression"

    if candidate.holdout.post_patch_fp > baseline.holdout.post_patch_fp:
        return "ROLLED_BACK", "holdout_post_patch_fp_regression"

    if candidate.train.f1 <= baseline.train.f1:
        return "ROLLED_BACK", "no_train_f1_improvement"

    return "ACCEPTED", "train_f1_improved_holdout_non_regressed"


def _verify_live_precondition(
    real_target: Path,
    patch: ArtifactPatch,
    snapshot: ArtifactsSnapshot,
    *,
    stage: str,
) -> None:
    expected_snap = snapshot.files.get(patch.target_rel_path)
    if expected_snap is None:
        # Controlled new file creation: target MUST still not exist
        if real_target.exists() or real_target.is_symlink():
            raise CommitAbortError(
                f"Controlled new target unexpectedly exists at {patch.target_rel_path}",
                stage=stage,
                target_path=patch.target_rel_path,
                replaced=False,
            )
        return

    try:
        st = os.lstat(real_target)
    except FileNotFoundError as exc:
        raise CommitAbortError(
            f"Target file vanished before commit: {patch.target_rel_path}",
            stage=stage,
            target_path=patch.target_rel_path,
            replaced=False,
            expected_sha256=expected_snap.sha256,
        ) from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CommitAbortError(
            f"Target file type changed before commit: {patch.target_rel_path}",
            stage=stage,
            target_path=patch.target_rel_path,
            replaced=False,
            expected_sha256=expected_snap.sha256,
        )

    live_bytes = real_target.read_bytes()
    live_sha = sha256_bytes(live_bytes)
    if live_sha != expected_snap.sha256:
        raise CommitAbortError(
            f"Concurrent external modification detected on {patch.target_rel_path}: "
            f"expected={expected_snap.sha256[:12]} actual={live_sha[:12]}",
            stage=stage,
            target_path=patch.target_rel_path,
            replaced=False,
            expected_sha256=expected_snap.sha256,
            actual_sha256=live_sha,
        )


def commit_accepted_patch(
    patch: ArtifactPatch,
    *,
    snapshot: ArtifactsSnapshot,
    replace_fn: ReplaceFn = os.replace,
    read_back_fn: ReadBackFn | None = None,
) -> tuple[str, dict[str, str]]:
    """Single-writer single-file os.replace commit with precondition and post-commit readback."""
    candidate_bytes = patch.new_content.encode("utf-8")
    candidate_sha = sha256_bytes(candidate_bytes)

    # 1. Re-validate real path boundary & symlink ancestors before staging
    try:
        real_target = validate_mutable_artifact_path(
            patch.target_rel_path, patch.patch_kind, repo_root=snapshot.repo_root
        )
    except ImmutableCoreViolationError as exc:
        raise CommitAbortError(
            f"Post-check path validation failed: {exc}",
            stage="pre_commit_path_recheck",
            target_path=patch.target_rel_path,
            replaced=False,
            expected_sha256=candidate_sha,
        ) from exc

    _verify_live_precondition(real_target, patch, snapshot, stage="pre_commit_hash_check")

    # 2. Write candidate bytes into same-directory temp file
    fd, tmp_name = tempfile.mkstemp(prefix=".yasa_commit_", dir=str(real_target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(candidate_bytes)
            fh.flush()
            os.fsync(fh.fileno())

        # Re-verify path & concurrent hash right before atomic single-file replace
        try:
            real_target = validate_mutable_artifact_path(
                patch.target_rel_path, patch.patch_kind, repo_root=snapshot.repo_root
            )
        except ImmutableCoreViolationError as exc:
            raise CommitAbortError(
                f"Path changed before os.replace: {exc}",
                stage="pre_replace_path_recheck",
                target_path=patch.target_rel_path,
                replaced=False,
                expected_sha256=candidate_sha,
            ) from exc

        _verify_live_precondition(real_target, patch, snapshot, stage="pre_replace_hash_check")

        try:
            replace_fn(tmp_path, real_target)
        except OSError as exc:
            raise CommitAbortError(
                f"os.replace failed for {patch.target_rel_path}: {exc}",
                stage="os_replace",
                target_path=patch.target_rel_path,
                replaced=False,
                expected_sha256=candidate_sha,
            ) from exc
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    # 3. Post-commit readback verification (failure here means replacement happened -> unverified!)
    reader = read_back_fn or (lambda p: p.read_bytes())
    try:
        verified_bytes = reader(real_target)
    except OSError as exc:
        raise CommitAbortError(
            f"Post-commit readback failed for {patch.target_rel_path}: {exc}",
            stage="post_commit_readback",
            target_path=patch.target_rel_path,
            replaced=True,
            expected_sha256=candidate_sha,
        ) from exc

    actual_sha = sha256_bytes(verified_bytes)
    if actual_sha != candidate_sha:
        raise CommitAbortError(
            f"Post-commit checksum mismatch on {patch.target_rel_path}: "
            f"expected={candidate_sha[:12]} actual={actual_sha[:12]}",
            stage="post_commit_verify",
            target_path=patch.target_rel_path,
            replaced=True,
            expected_sha256=candidate_sha,
            actual_sha256=actual_sha,
        )

    # 4. Recompute authoritative normalized bundle & playbook hashes
    rule_files = sorted(
        f"artifacts/rules/{p.name}"
        for p in (snapshot.artifacts_root / "rules").iterdir()
        if p.is_file() and p.name.endswith(".json")
    )
    new_rule_hash = load_rule_bundle(
        rule_files, base_dir=snapshot.repo_root
    ).manifest.rule_bundle_hash
    new_pb_hashes = load_playbooks(
        DEFAULT_PLAYBOOK_RELATIVE_PATHS, base_dir=snapshot.repo_root
    ).hashes
    return new_rule_hash, new_pb_hashes
