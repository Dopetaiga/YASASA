"""Benchmark manifest loading, split-lock fingerprinting, and read-only snapshot export."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self

import yaml
from pydantic import ValidationError

from ..models import json_sha256
from ..runner.staging import create_staging_view
from .models import BenchmarkManifest, CvePairCase, SplitName

_REMOTE_SCHEMES = ("http://", "https://", "ssh://", "git://", "git@")


class DatasetConfigError(ValueError):
    """Raised when a benchmark manifest or read-only snapshot export fails configuration checks."""


@dataclass(frozen=True, slots=True)
class LoadedBenchmark:
    """Validated benchmark manifest with immutable split lock and deterministic fingerprint."""

    manifest: BenchmarkManifest
    manifest_dir: Path
    dataset_fingerprint: str
    split_by_case_id: dict[str, SplitName]

    @property
    def train_cases(self) -> list[CvePairCase]:
        return [c for c in self.manifest.cases if c.split == "train"]

    @property
    def holdout_cases(self) -> list[CvePairCase]:
        return [c for c in self.manifest.cases if c.split == "holdout"]


def compute_dataset_fingerprint(manifest: BenchmarkManifest) -> str:
    """Compute a deterministic SHA-256 over the sorted, normalized manifest."""
    normalized = {
        "dataset_name": manifest.dataset_name,
        "line_tolerance": manifest.line_tolerance,
        "cases": [
            case.model_dump(mode="json") for case in sorted(manifest.cases, key=lambda c: c.case_id)
        ],
    }
    return json_sha256(normalized)


def load_benchmark_manifest(path: str | Path) -> LoadedBenchmark:
    """Load and validate a YAML or JSON CVE-pair benchmark manifest."""
    manifest_path = Path(path).expanduser().resolve()
    if not manifest_path.is_file():
        raise DatasetConfigError(f"Benchmark manifest not found: {manifest_path}")

    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise DatasetConfigError(f"Failed to read manifest {manifest_path}: {exc}") from exc

    try:
        if manifest_path.suffix.lower() == ".json":
            raw_data = json.loads(raw_text)
        else:
            raw_data = yaml.safe_load(raw_text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise DatasetConfigError(f"Invalid manifest syntax in {manifest_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise DatasetConfigError(f"Manifest {manifest_path} must be a mapping object")

    try:
        manifest = BenchmarkManifest.model_validate(raw_data)
    except ValidationError as exc:
        raise DatasetConfigError(f"Invalid benchmark manifest {manifest_path}: {exc}") from exc

    split_map = {case.case_id: case.split for case in manifest.cases}
    return LoadedBenchmark(
        manifest=manifest,
        manifest_dir=manifest_path.parent,
        dataset_fingerprint=compute_dataset_fingerprint(manifest),
        split_by_case_id=split_map,
    )


@dataclass
class IsolatedCaseSnapshot:
    """Read-only temporary physical copies of a case's pre-patch and post-patch trees."""

    case_id: str
    pre_dir: Path
    post_dir: Path
    root_tmp_dir: Path
    warnings: list[str] = field(default_factory=list)
    _cleaned: bool = field(default=False, init=False, repr=False)

    def cleanup(self) -> list[str]:
        if not self._cleaned:
            self._cleaned = True
            try:
                shutil.rmtree(self.root_tmp_dir)
            except FileNotFoundError:
                pass
            except OSError as exc:
                self.warnings.append(f"Failed to clean temporary snapshot: {exc}")
        return list(self.warnings)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()


def _copy_local_tree(
    ref_path: str,
    *,
    manifest_dir: Path,
    dest_dir: Path,
    include_subdirs: Sequence[str],
) -> None:
    candidate = Path(ref_path).expanduser()
    src = candidate if candidate.is_absolute() else (manifest_dir / candidate)
    resolved = src.resolve(strict=False)
    if not resolved.exists() or not resolved.is_dir():
        raise DatasetConfigError(f"Local sample directory not found: {ref_path}")

    with create_staging_view(
        resolved,
        excluded_dirs=(".git", ".yasa-cache"),
        include_subdirs=include_subdirs or None,
    ) as view:
        shutil.copytree(view.staging_dir, dest_dir)


def _safe_extract_tar_bytes(tar_bytes: bytes, dest_dir: Path) -> list[str]:
    """Safely extract regular files from a git archive tar stream without following symlinks."""
    warnings: list[str] = []
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            raw_name = member.name.strip()
            if not raw_name or raw_name in {".", "./"}:
                continue
            normalized = raw_name.lstrip("./") if raw_name.startswith("./") else raw_name
            if not normalized:
                continue
            parts = Path(normalized).parts
            if Path(normalized).is_absolute() or ".." in parts:
                raise DatasetConfigError(f"Unsafe path in git archive member: {raw_name}")
            if member.issym() or member.islnk():
                warnings.append(f"Skipped link in git archive: {normalized}")
                continue
            if member.isdir():
                target = (resolved_dest / normalized).resolve(strict=False)
                if not target.is_relative_to(resolved_dest):
                    raise DatasetConfigError(f"Archive directory escapes root: {raw_name}")
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                warnings.append(f"Skipped non-regular archive entry: {normalized}")
                continue
            target = (resolved_dest / normalized).resolve(strict=False)
            if not target.is_relative_to(resolved_dest):
                raise DatasetConfigError(f"Archive file escapes root: {raw_name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is not None:
                target.write_bytes(extracted.read())
    return warnings


def _export_git_commit_readonly(
    repo_url: str,
    commit_ref: str,
    *,
    manifest_dir: Path,
    dest_dir: Path,
    include_subdirs: Sequence[str],
    offline: bool,
    git_bin: str | None,
    timeout_seconds: float,
) -> list[str]:
    repo_str = repo_url.strip()
    if any(repo_str.lower().startswith(prefix) for prefix in _REMOTE_SCHEMES):
        if offline:
            raise DatasetConfigError(
                f"Offline mode forbids remote git repository access: {repo_str}"
            )
        raise DatasetConfigError(
            "Only local read-only git repository mirrors are supported for deterministic export"
        )

    resolved_git = shutil.which(git_bin) if git_bin else shutil.which("git")
    if not resolved_git:
        raise DatasetConfigError("Required 'git' executable not found on PATH")

    raw_repo = Path(repo_str).expanduser()
    repo_path = raw_repo if raw_repo.is_absolute() else (manifest_dir / raw_repo)
    repo_path = repo_path.resolve(strict=False)
    if not repo_path.exists() or not repo_path.is_dir():
        raise DatasetConfigError(f"Local git repository not found: {repo_path}")

    # Pure read-only archive into memory -> extract safely into system temp dir.
    # Never mutates source repo working tree, index, refs, or .git metadata.
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    cmd = [resolved_git, "-C", str(repo_path), "archive", "--format=tar", commit_ref]
    if include_subdirs:
        cmd.append("--")
        cmd.extend(include_subdirs)

    try:
        proc = subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DatasetConfigError(
            f"git archive timed out for {repo_path}@{commit_ref} after {timeout_seconds}s"
        ) from exc
    except OSError as exc:
        raise DatasetConfigError(f"Failed to execute git binary '{resolved_git}': {exc}") from exc

    if proc.returncode != 0:
        err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
        raise DatasetConfigError(
            f"git archive failed for {repo_path}@{commit_ref}: {err_msg or 'unknown error'}"
        )

    return _safe_extract_tar_bytes(proc.stdout, dest_dir)


def export_case_snapshots(
    case: CvePairCase,
    *,
    manifest_dir: Path,
    offline: bool = True,
    git_bin: str | None = None,
    timeout_seconds: float = 30.0,
) -> IsolatedCaseSnapshot:
    """Export read-only physical copies of a case's pre-patch and post-patch trees into /tmp."""
    root_tmp = Path(tempfile.mkdtemp(prefix=f"yasa_case_{case.case_id}_"))
    pre_dir = root_tmp / "pre"
    post_dir = root_tmp / "post"
    warnings: list[str] = []

    try:
        if case.source_kind == "local_dir":
            _copy_local_tree(
                case.pre_patch_ref,
                manifest_dir=manifest_dir,
                dest_dir=pre_dir,
                include_subdirs=case.include_subdirs,
            )
            _copy_local_tree(
                case.post_patch_ref,
                manifest_dir=manifest_dir,
                dest_dir=post_dir,
                include_subdirs=case.include_subdirs,
            )
        else:
            assert case.repo_url is not None
            warnings.extend(
                _export_git_commit_readonly(
                    case.repo_url,
                    case.pre_patch_ref,
                    manifest_dir=manifest_dir,
                    dest_dir=pre_dir,
                    include_subdirs=case.include_subdirs,
                    offline=offline,
                    git_bin=git_bin,
                    timeout_seconds=timeout_seconds,
                )
            )
            warnings.extend(
                _export_git_commit_readonly(
                    case.repo_url,
                    case.post_patch_ref,
                    manifest_dir=manifest_dir,
                    dest_dir=post_dir,
                    include_subdirs=case.include_subdirs,
                    offline=offline,
                    git_bin=git_bin,
                    timeout_seconds=timeout_seconds,
                )
            )
    except Exception:
        shutil.rmtree(root_tmp, ignore_errors=True)
        raise

    return IsolatedCaseSnapshot(
        case_id=case.case_id,
        pre_dir=pre_dir,
        post_dir=post_dir,
        root_tmp_dir=root_tmp,
        warnings=warnings,
    )
