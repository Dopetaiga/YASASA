"""Deterministic subdirectory sharding for large repositories and monorepos."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from ..artifacts import RuleBundle
from ..languages import PYTHON_PROFILE, LanguageProfile
from ..models import NormalizedFinding, RunStatus, ScanDiagnostics
from .executor import CommandBuilder, RunResult, YasaPythonRunner
from .normalizer import merge_dedup_findings
from .staging import REQUIRED_EXCLUSIONS, StagingView

_MONOREPO_CONTAINERS: frozenset[str] = frozenset(
    {"packages", "apps", "services", "libs", "modules"}
)


@dataclass(frozen=True, slots=True)
class SourceShard:
    """One isolated YASA scan shard defined by its human label and relative include paths."""

    label: str
    include_paths: tuple[str, ...]


def _is_excluded(rel_parts: tuple[str, ...], excluded_set: set[str]) -> bool:
    for part in rel_parts:
        if part in excluded_set or part.startswith("."):
            return True
    rel_joined = "/".join(rel_parts)
    for pattern in excluded_set:
        if "/" in pattern and (rel_joined == pattern or rel_joined.startswith(f"{pattern}/")):
            return True
    return False


def _dir_has_source_files(
    directory: Path,
    rel_prefix: Path,
    *,
    extensions: frozenset[str],
    excluded_set: set[str],
) -> bool:
    for current, dirnames, filenames in os.walk(directory, followlinks=False):
        cur_path = Path(current)
        rel_cur = (
            rel_prefix if cur_path == directory else rel_prefix / cur_path.relative_to(directory)
        )
        kept: list[str] = []
        for dname in sorted(dirnames):
            d_rel = rel_cur / dname
            if _is_excluded(d_rel.parts, excluded_set):
                continue
            if (cur_path / dname).is_symlink():
                continue
            kept.append(dname)
        dirnames[:] = kept
        for fname in filenames:
            if fname.startswith("."):
                continue
            fpath = cur_path / fname
            if fpath.is_symlink():
                continue
            if fpath.suffix.lower() in extensions:
                return True
    return False


def _direct_source_files(
    directory: Path,
    rel_prefix: Path,
    *,
    extensions: frozenset[str],
    excluded_set: set[str],
) -> list[str]:
    files: list[str] = []
    try:
        with os.scandir(directory) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return files
    for entry in entries:
        if entry.name.startswith(".") or entry.is_symlink():
            continue
        if not entry.is_file(follow_symlinks=False):
            continue
        rel = Path(entry.name) if rel_prefix == Path(".") else rel_prefix / entry.name
        if _is_excluded(rel.parts, excluded_set):
            continue
        if Path(entry.name).suffix.lower() in extensions:
            files.append(rel.as_posix())
    return files


def discover_source_shards(
    target_dir: Path,
    *,
    profile: LanguageProfile = PYTHON_PROFILE,
    excluded_dirs: Sequence[str] = (),
    include_subdirs: Sequence[str] | None = None,
) -> list[SourceShard]:
    """Discover deterministic first-level source shards (expanding monorepo containers)."""
    resolved = target_dir.expanduser().resolve()
    excluded_set = {
        item.strip().strip("/") for item in (*excluded_dirs, *REQUIRED_EXCLUSIONS) if item
    }

    roots: list[tuple[Path, Path]] = []
    if include_subdirs:
        for raw in include_subdirs:
            clean = raw.strip().strip("/")
            if not clean:
                continue
            cand = (resolved / clean).resolve(strict=False)
            if not cand.is_relative_to(resolved) or not cand.exists():
                continue
            rel = cand.relative_to(resolved)
            if _is_excluded(rel.parts, excluded_set):
                continue
            roots.append((cand, rel))
    else:
        roots.append((resolved, Path(".")))

    shards: list[SourceShard] = []
    root_files: list[str] = []

    def _expand_dir(scan_dir: Path, rel_dir: Path, *, allow_container_expand: bool) -> None:
        direct_files = _direct_source_files(
            scan_dir, rel_dir, extensions=profile.source_extensions, excluded_set=excluded_set
        )
        root_files.extend(direct_files)

        try:
            with os.scandir(scan_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return

        for entry in entries:
            if entry.name.startswith(".") or entry.is_symlink():
                continue
            if not entry.is_dir(follow_symlinks=False):
                continue
            sub_path = Path(entry.path)
            sub_rel = Path(entry.name) if rel_dir == Path(".") else rel_dir / entry.name
            if _is_excluded(sub_rel.parts, excluded_set):
                continue
            if not _dir_has_source_files(
                sub_path,
                sub_rel,
                extensions=profile.source_extensions,
                excluded_set=excluded_set,
            ):
                continue

            if (
                allow_container_expand
                and entry.name.lower() in _MONOREPO_CONTAINERS
                and not _direct_source_files(
                    sub_path,
                    sub_rel,
                    extensions=profile.source_extensions,
                    excluded_set=excluded_set,
                )
            ):
                _expand_dir(sub_path, sub_rel, allow_container_expand=False)
            else:
                posix = sub_rel.as_posix()
                shards.append(SourceShard(label=posix, include_paths=(posix,)))

    for root_path, rel_root in roots:
        if root_path.is_file():
            if root_path.suffix.lower() in profile.source_extensions:
                root_files.append(rel_root.as_posix())
        elif root_path.is_dir():
            _expand_dir(root_path, rel_root, allow_container_expand=True)

    if root_files:
        dedup_root = tuple(dict.fromkeys(sorted(root_files)))
        shards.insert(0, SourceShard(label="<root>", include_paths=dedup_root))

    return shards


def select_files_for_shards(
    accessible_files: frozenset[str],
    shards: Sequence[SourceShard],
) -> tuple[str, ...]:
    """Map structured SourceShards strictly to accessible files without parsing warning text."""
    selected: set[str] = set()
    for shard in shards:
        if shard.label == "<root>":
            root_set = {p.strip("/") for p in shard.include_paths}
            selected.update(accessible_files & root_set)
            continue
        for raw_prefix in shard.include_paths:
            prefix = raw_prefix.strip("/")
            if not prefix:
                continue
            dir_prefix = f"{prefix}/"
            for rel in accessible_files:
                if rel == prefix or rel.startswith(dir_prefix):
                    selected.add(rel)
    return tuple(sorted(selected))


def _sum_optional(values: Sequence[int | None]) -> int | None:
    present = [v for v in values if v is not None]
    return sum(present) if present else None


def run_sharded_scan(
    runner: YasaPythonRunner,
    target_dir: Path,
    *,
    full_staging: StagingView,
    rule_paths: Sequence[str | Path],
    base_dir: Path | None = None,
    include_subdirs: Sequence[str] | None = None,
    output_dir: Path | None = None,
    cache_path: Path | None = None,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
    profile: LanguageProfile = PYTHON_PROFILE,
    rule_bundle_override: RuleBundle | None = None,
) -> RunResult:
    """Run YASA independently per source shard, isolating timeouts and merging findings."""
    shards = discover_source_shards(
        target_dir,
        profile=profile,
        excluded_dirs=runner.settings.excluded_dirs,
        include_subdirs=include_subdirs,
    )
    if len(shards) <= 1:
        return runner.run_scan(
            target_dir,
            rule_paths=rule_paths,
            base_dir=base_dir,
            include_subdirs=include_subdirs,
            output_dir=output_dir,
            cache_path=cache_path,
            staging=full_staging,
            command_builder=command_builder,
            skip_binary_check=skip_binary_check,
            yasa_version_override=yasa_version_override,
            profile=profile,
            rule_bundle_override=rule_bundle_override,
        )

    all_findings: list[NormalizedFinding] = []
    merged_parse_failures: dict[str, str] = {}
    warnings: list[str] = []
    log_parts: list[str] = []
    shard_statuses: list[RunStatus] = []
    timed_out_shards: list[SourceShard] = []
    files_counts: list[int | None] = []
    ep_counts: list[int | None] = []
    src_counts: list[int | None] = []
    sink_counts: list[int | None] = []
    any_timed_out = False
    last_exit_code: int | None = 0
    yasa_version: str | None = yasa_version_override
    rule_manifest = None

    for shard in shards:
        res = runner.run_scan(
            target_dir,
            rule_paths=rule_paths,
            base_dir=base_dir,
            include_subdirs=shard.include_paths,
            output_dir=output_dir,
            cache_path=cache_path,
            staging=None,
            command_builder=command_builder,
            skip_binary_check=skip_binary_check,
            yasa_version_override=yasa_version,
            profile=profile,
            rule_bundle_override=rule_bundle_override,
        )
        diag = res.diagnostics
        if rule_manifest is None and res.rule_manifest is not None:
            rule_manifest = res.rule_manifest
        if yasa_version is None and diag.yasa_version is not None:
            yasa_version = diag.yasa_version

        shard_statuses.append(diag.run_status)
        if diag.timed_out:
            any_timed_out = True
        if diag.yasa_exit_code not in (None, 0):
            last_exit_code = diag.yasa_exit_code
        elif last_exit_code == 0 and diag.yasa_exit_code is not None:
            last_exit_code = diag.yasa_exit_code

        merged_parse_failures.update(diag.parse_failures)
        files_counts.append(diag.files_scanned)
        ep_counts.append(diag.entrypoints_count)
        src_counts.append(diag.sources_count)
        sink_counts.append(diag.sinks_count)

        if diag.run_status in {"COMPLETED", "PARTIAL"}:
            all_findings.extend(res.findings)
            if diag.run_status == "PARTIAL":
                warnings.append(
                    f"Shard '{shard.label}' completed as PARTIAL "
                    f"(parse_failures={len(diag.parse_failures)})"
                )
        elif diag.run_status == "TIMED_OUT":
            timed_out_shards.append(shard)
            warnings.append(f"Shard '{shard.label}' TIMED_OUT after {diag.timeout_seconds}s")
        else:
            detail = f": {diag.warnings[0]}" if diag.warnings else ""
            warnings.append(f"Shard '{shard.label}' failed with {diag.run_status}{detail}")

        for w in diag.warnings:
            warnings.append(f"[{shard.label}] {w}")

        if diag.log_excerpt:
            log_parts.append(f"=== Shard {shard.label} ({diag.run_status}) ===\n{diag.log_excerpt}")

    succeeded = [s for s in shard_statuses if s in {"COMPLETED", "PARTIAL"}]
    if not succeeded:
        if all(s == "CONFIG_ERROR" for s in shard_statuses):
            agg_status: RunStatus = "CONFIG_ERROR"
        elif all(s == "TIMED_OUT" for s in shard_statuses):
            agg_status = "TIMED_OUT"
        elif all(s == "INVALID_OUTPUT" for s in shard_statuses):
            agg_status = "INVALID_OUTPUT"
        else:
            agg_status = "ENGINE_ERROR"
    elif len(succeeded) < len(shard_statuses) or any(s == "PARTIAL" for s in shard_statuses):
        agg_status = "PARTIAL"
    else:
        agg_status = "COMPLETED"

    merged_findings = merge_dedup_findings(all_findings)
    bounded_log = "\n\n".join(log_parts)[: runner.max_log_bytes]

    diagnostics = ScanDiagnostics(
        run_status=agg_status,
        yasa_exit_code=last_exit_code,
        yasa_version=yasa_version,
        excluded_dirs=full_staging.excluded_dirs,
        skipped_symlinks=full_staging.skipped_symlinks,
        parse_failures=dict(sorted(merged_parse_failures.items())),
        files_scanned=_sum_optional(files_counts),
        entrypoints_count=_sum_optional(ep_counts),
        sources_count=_sum_optional(src_counts),
        sinks_count=_sum_optional(sink_counts),
        mem_limit_env_mb=runner.settings.yasa_mem_limit_delta_mb,
        timeout_seconds=runner.settings.yasa_timeout_seconds,
        timed_out=any_timed_out,
        log_excerpt=bounded_log,
        warnings=warnings,
    )
    return RunResult(
        diagnostics=diagnostics,
        findings=merged_findings,
        rule_manifest=rule_manifest,
        repo_fingerprint=full_staging.repo_fingerprint,
        timed_out_shards=tuple(timed_out_shards),
    )
