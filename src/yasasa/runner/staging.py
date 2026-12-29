"""Read-only physical staging view with strict path-boundary enforcement."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
import stat
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self
from urllib.parse import unquote, urlsplit

from ..languages import PYTHON_PROFILE
from ..models import json_sha256

REQUIRED_EXCLUSIONS: tuple[str, ...] = (".git", ".yasa-cache")
DEFAULT_EXCLUDED_DIRS: tuple[str, ...] = (
    "tests",
    "test",
    "__tests__",
    "docs",
    ".venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".next",
    "coverage",
)
MODEL_ACCESS_MAX_BYTES: int = 262_144
ACCESS_POLICY_VERSION: str = "model_access_v3"

# Shared sensitive filename patterns (also imported by yasasa.recon.manifest to prevent drift).
SENSITIVE_BASENAME_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
)

# Additional patterns rejected for config allowlist files and Stage 0 dependency manifests
# (ordinary .py/.js/.ts business source files like token.py or credentials.py rely on redaction_v4).
CONFIG_SENSITIVE_BASENAME_PATTERNS: tuple[str, ...] = (
    "*secret*",
    "*credential*",
    "*passwd*",
    "*password*",
    "*token*",
    "*prod*",
    "*local*",
)

_ALLOWED_CONFIG_EXACT_BASENAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "tsconfig.json",
        "pyproject.toml",
        "setup.cfg",
        "next.config.js",
        "next.config.mjs",
        "next.config.cjs",
        "next.config.ts",
        "next.config.mts",
        "next.config.cts",
        "vite.config.js",
        "vite.config.mjs",
        "vite.config.cjs",
        "vite.config.ts",
        "vite.config.mts",
        "vite.config.cts",
    }
)
_ALLOWED_CONFIG_GLOB_PATTERNS: tuple[str, ...] = ("docker-compose*.yml",)


def is_sensitive_basename(name: str, *, include_config_patterns: bool = False) -> bool:
    """Return True if basename matches sensitive key/cert/env (and optionally config) patterns."""
    lower = name.lower()
    patterns = (
        (*SENSITIVE_BASENAME_PATTERNS, *CONFIG_SENSITIVE_BASENAME_PATTERNS)
        if include_config_patterns
        else SENSITIVE_BASENAME_PATTERNS
    )
    return any(fnmatch.fnmatch(lower, pat) for pat in patterns)


def _is_github_workflow_path(parts: Sequence[str], lower_name: str) -> bool:
    """Narrow exception for non-hidden .github/workflows/*.{yml,yaml} files only."""
    return (
        len(parts) == 3
        and parts[0] == ".github"
        and parts[1] == "workflows"
        and not parts[2].startswith(".")
        and lower_name.endswith((".yml", ".yaml"))
    )


def _matches_config_allowlist(lower_name: str) -> bool:
    if lower_name in _ALLOWED_CONFIG_EXACT_BASENAMES:
        return True
    return any(fnmatch.fnmatch(lower_name, pat) for pat in _ALLOWED_CONFIG_GLOB_PATTERNS)


def evaluate_model_access(
    rel_posix: str,
    size_bytes: int,
    *,
    via_symlink: bool = False,
    allowed_extensions: frozenset[str] = PYTHON_PROFILE.source_extensions,
) -> str | None:
    """Return exclusion reason if rel_posix must NOT enter model_accessible_files, else None."""
    if via_symlink:
        return "symlink_origin"
    parts = [p for p in rel_posix.split("/") if p]
    if not parts:
        return "invalid_path"
    lower_name = parts[-1].lower()
    # Evaluate narrow .github/workflows/*.{yml,yaml} exception BEFORE hidden_path check.
    is_gh_workflow = _is_github_workflow_path(parts, lower_name)
    if not is_gh_workflow and any(part.startswith(".") for part in parts):
        return "hidden_path"
    if is_sensitive_basename(lower_name):
        return "sensitive_filename"
    is_config_candidate = is_gh_workflow or _matches_config_allowlist(lower_name)
    if is_config_candidate:
        if is_sensitive_basename(lower_name, include_config_patterns=True):
            return "sensitive_filename"
    elif not any(lower_name.endswith(ext) for ext in allowed_extensions):
        return (
            "non_python_file"
            if allowed_extensions == PYTHON_PROFILE.source_extensions
            else "unsupported_extension"
        )
    if size_bytes > MODEL_ACCESS_MAX_BYTES:
        return "exceeds_size_limit"
    return None


def validate_output_dir(output_dir: Path, target_dir: Path | None = None) -> Path:
    """Reject symlink output_dir (or symlink ancestors) or an output_dir inside target_dir."""
    expanded = output_dir.expanduser()
    cur = Path("/")
    for part in expanded.absolute().parts[1:]:
        if part == ".":
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise ValueError(f"Cannot inspect output_dir: {exc}") from None
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("output_dir must not itself be a symlink or traverse a symlink")

    resolved_output = expanded.resolve(strict=False)
    if target_dir is not None:
        resolved_target = target_dir.expanduser().resolve(strict=False)
        if resolved_output == resolved_target or resolved_output.is_relative_to(resolved_target):
            raise ValueError(f"output_dir must be outside the target directory: {resolved_output}")
    return resolved_output


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def compute_directory_fingerprint(directory: Path) -> dict[str, str]:
    """Snapshot all regular files under a directory as {rel_posix: sha256} without mutating it."""
    root = directory.expanduser().resolve()
    manifest: dict[str, str] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur_path = Path(current)
        for name in filenames:
            item = cur_path / name
            rel = item.relative_to(root).as_posix()
            if item.is_symlink():
                manifest[rel] = f"symlink:{os.readlink(item)}"
            elif item.is_file():
                manifest[rel] = _sha256_file(item)
    return manifest


@dataclass
class StagingView:
    """Isolated physical copy of target source files outside the target directory."""

    target_dir: Path
    staging_dir: Path
    excluded_dirs: list[str]
    skipped_symlinks: dict[str, str]
    file_manifest: dict[str, str]
    repo_fingerprint: str
    model_accessible_files: frozenset[str] = field(default_factory=frozenset)
    model_excluded_reasons: dict[str, str] = field(default_factory=dict)
    _cleaned: bool = field(default=False, init=False, repr=False)

    def resolve_to_relative(self, raw_path: str) -> str | None:
        """Map an engine-reported path back to a registered relative path inside staging."""
        if not raw_path or not raw_path.strip():
            return None

        candidate_str = raw_path.strip()
        if candidate_str.startswith("file://"):
            parsed = urlsplit(candidate_str)
            candidate_str = unquote(parsed.path)

        # Normalize Windows-style separators defensively just in case
        normalized = candidate_str.replace("\\", "/")
        candidate = Path(normalized)

        staging_root = self.staging_dir.resolve()
        if candidate.is_absolute():
            try:
                resolved = candidate.resolve(strict=False)
                rel = resolved.relative_to(staging_root).as_posix()
                return rel if rel in self.file_manifest else None
            except ValueError:
                # YASA SARIF often emits source-root-relative URIs like "file:///app/routes.py"
                stripped = normalized.lstrip("/")
                if stripped and ".." not in Path(stripped).parts:
                    combined = (staging_root / stripped).resolve(strict=False)
                    try:
                        rel = combined.relative_to(staging_root).as_posix()
                        return rel if rel in self.file_manifest else None
                    except ValueError:
                        return None
                return None
        else:
            # Reject any path attempting traversal outside staging_root
            combined = (staging_root / candidate).resolve(strict=False)
            try:
                rel = combined.relative_to(staging_root).as_posix()
            except ValueError:
                return None

        return rel if rel in self.file_manifest else None

    def cleanup(self) -> None:
        if not self._cleaned:
            self._cleaned = True
            shutil.rmtree(self.staging_dir, ignore_errors=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()


def _normalize_excluded_names(excluded_dirs: Sequence[str]) -> list[str]:
    names: list[str] = []
    for raw in (*excluded_dirs, *REQUIRED_EXCLUSIONS):
        cleaned = raw.strip().strip("/")
        if cleaned and cleaned not in names:
            names.append(cleaned)
    return names


def _is_excluded_rel(rel_parts: tuple[str, ...], excluded_set: set[str]) -> bool:
    for part in rel_parts:
        if part in excluded_set:
            return True
    rel_joined = "/".join(rel_parts)
    for pattern in excluded_set:
        if "/" in pattern and (rel_joined == pattern or rel_joined.startswith(f"{pattern}/")):
            return True
    return False


def _validate_external_write_path(path: Path | None, target_root: Path, label: str) -> None:
    if path is None:
        return
    resolved = path.expanduser().resolve(strict=False)
    if resolved == target_root or resolved.is_relative_to(target_root):
        raise ValueError(f"{label} must be outside the target directory: {resolved}")


def create_staging_view(
    target_dir: Path,
    *,
    excluded_dirs: Sequence[str] = DEFAULT_EXCLUDED_DIRS,
    include_subdirs: Sequence[str] | None = None,
    output_dir: Path | None = None,
    cache_path: Path | None = None,
    allowed_extensions: frozenset[str] = PYTHON_PROFILE.source_extensions,
) -> StagingView:
    """Create a physical filtered copy of target_dir in a fresh temporary directory."""
    resolved_target = target_dir.expanduser().resolve()
    if not resolved_target.exists() or not resolved_target.is_dir():
        raise ValueError(f"Target directory does not exist or is not a directory: {target_dir}")

    _validate_external_write_path(output_dir, resolved_target, "output_dir")
    _validate_external_write_path(cache_path, resolved_target, "cache_path")

    normalized_exclusions = _normalize_excluded_names(excluded_dirs)
    excluded_set = set(normalized_exclusions)

    roots_to_copy: list[tuple[Path, Path]] = []
    if include_subdirs:
        for raw_sub in include_subdirs:
            sub_clean = raw_sub.strip().strip("/")
            if not sub_clean:
                continue
            sub_path = (resolved_target / sub_clean).resolve(strict=False)
            if not sub_path.is_relative_to(resolved_target):
                raise ValueError(f"include_subdir escapes target directory: {raw_sub}")
            if not sub_path.exists():
                raise ValueError(f"include_subdir does not exist: {raw_sub}")
            rel_sub = sub_path.relative_to(resolved_target)
            if _is_excluded_rel(rel_sub.parts, excluded_set):
                continue
            roots_to_copy.append((sub_path, rel_sub))
    else:
        roots_to_copy.append((resolved_target, Path(".")))

    staging_dir = Path(tempfile.mkdtemp(prefix="yasa_staging_"))
    skipped_symlinks: dict[str, str] = {}
    file_manifest: dict[str, str] = {}
    accessible_files: set[str] = set()
    model_excluded_reasons: dict[str, str] = {}

    def _copy_file_entry(src_file: Path, rel_path: Path, *, via_symlink: bool = False) -> None:
        rel_posix = rel_path.as_posix()
        if rel_posix in file_manifest:
            return
        dst_file = (staging_dir / rel_path).resolve(strict=False)
        if not dst_file.is_relative_to(staging_dir.resolve()):
            raise ValueError(f"Refusing to write outside staging directory: {rel_posix}")
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_file, dst_file)
        file_manifest[rel_posix] = _sha256_file(dst_file)
        try:
            size_bytes = dst_file.stat().st_size
        except OSError:
            size_bytes = MODEL_ACCESS_MAX_BYTES + 1
        reason = evaluate_model_access(
            rel_posix,
            size_bytes,
            via_symlink=via_symlink,
            allowed_extensions=allowed_extensions,
        )
        if reason is None:
            accessible_files.add(rel_posix)
        else:
            model_excluded_reasons[rel_posix] = reason

    def _walk_dir(
        src_dir: Path,
        rel_prefix: Path,
        active_inodes: set[tuple[int, int]],
        *,
        via_symlink: bool = False,
    ) -> None:
        try:
            dir_stat = src_dir.stat()
        except OSError:
            return
        inode_key = (dir_stat.st_dev, dir_stat.st_ino)
        if inode_key in active_inodes:
            return
        next_inodes = active_inodes | {inode_key}

        with os.scandir(src_dir) as it:
            entries = sorted(it, key=lambda e: e.name)

        for entry in entries:
            rel_path = Path(entry.name) if rel_prefix == Path(".") else rel_prefix / entry.name
            rel_posix = rel_path.as_posix()

            if _is_excluded_rel(rel_path.parts, excluded_set):
                continue

            entry_path = Path(entry.path)
            if entry.is_symlink():
                if not entry_path.exists():
                    skipped_symlinks[rel_posix] = "broken_symlink"
                    continue
                try:
                    real_target = entry_path.resolve(strict=True)
                except OSError:
                    skipped_symlinks[rel_posix] = "broken_symlink"
                    continue
                if not real_target.is_relative_to(resolved_target):
                    skipped_symlinks[rel_posix] = "out_of_root_symlink"
                    continue
                real_rel = real_target.relative_to(resolved_target)
                if real_rel.parts and _is_excluded_rel(real_rel.parts, excluded_set):
                    skipped_symlinks[rel_posix] = "excluded_target_symlink"
                    continue
                if real_target.is_dir():
                    real_stat = real_target.stat()
                    if (real_stat.st_dev, real_stat.st_ino) in next_inodes:
                        skipped_symlinks[rel_posix] = "cyclic_symlink"
                        continue
                    _walk_dir(real_target, rel_path, next_inodes, via_symlink=True)
                elif real_target.is_file():
                    _copy_file_entry(real_target, rel_path, via_symlink=True)
                else:
                    skipped_symlinks[rel_posix] = "unsupported_symlink_target"
                continue

            if entry.is_dir(follow_symlinks=False):
                _walk_dir(entry_path, rel_path, next_inodes, via_symlink=via_symlink)
            elif entry.is_file(follow_symlinks=False):
                _copy_file_entry(entry_path, rel_path, via_symlink=via_symlink)

    try:
        for src_root, rel_root in roots_to_copy:
            root_via_symlink = False
            if rel_root != Path("."):
                cur = resolved_target
                for part in rel_root.parts:
                    cur = cur / part
                    if cur.is_symlink():
                        root_via_symlink = True
                        break
            if src_root.is_file():
                _copy_file_entry(src_root, rel_root, via_symlink=root_via_symlink)
            else:
                _walk_dir(src_root, rel_root, set(), via_symlink=root_via_symlink)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    sorted_manifest = dict(sorted(file_manifest.items()))
    repo_fingerprint = json_sha256([[rel, sha] for rel, sha in sorted_manifest.items()])

    return StagingView(
        target_dir=resolved_target,
        staging_dir=staging_dir,
        excluded_dirs=normalized_exclusions,
        skipped_symlinks=dict(sorted(skipped_symlinks.items())),
        file_manifest=sorted_manifest,
        repo_fingerprint=repo_fingerprint,
        model_accessible_files=frozenset(sorted(accessible_files)),
        model_excluded_reasons=dict(sorted(model_excluded_reasons.items())),
    )
