"""Immutable-core path whitelist, raw-byte artifact snapshots, temp copy & patch precheck."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import shutil
import stat
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Literal, Self

from ..artifacts import (
    DEFAULT_PLAYBOOK_RELATIVE_PATHS,
    DEFAULT_RULE_RELATIVE_PATH,
    ArtifactValidationError,
    load_playbooks,
    load_rule_bundle,
)
from ..eval.dataset import LoadedBenchmark
from ..eval.models import ArtifactPatch, FailureAttribution
from ..security import contains_credential_pattern
from .attribution import assert_train_cases_only

_FORBIDDEN_EXPLOIT_MARKERS = (
    "generate exploit payload",
    "reverse shell",
    "bash -i >& /dev/tcp",
    "attack payload",
)


class ImmutableCoreViolationError(ValueError):
    """Raised when a patch attempts to target any path outside allowed mutable artifacts."""


@dataclass(frozen=True, slots=True)
class ArtifactFileSnapshot:
    rel_path: str
    raw_bytes: bytes
    sha256: str
    inode: int
    mtime_ns: int
    mode: int
    size: int


@dataclass(frozen=True, slots=True)
class ArtifactsSnapshot:
    repo_root: Path
    artifacts_root: Path
    files: dict[str, ArtifactFileSnapshot]
    rule_bundle_hash: str
    playbook_hashes: dict[str, str]


@dataclass
class CandidateWorkspace:
    """Isolated physical copy of mutable artifacts in a system temp dir."""

    temp_root: Path
    temp_artifacts_root: Path
    _cleaned: bool = field(default=False, init=False, repr=False)

    def cleanup(self) -> None:
        if not self._cleaned:
            self._cleaned = True
            shutil.rmtree(self.temp_root, ignore_errors=True)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_no_symlink_ancestors(path: Path, stop_at: Path) -> None:
    resolved_stop = stop_at.resolve()
    cur = path
    while True:
        if cur.is_symlink():
            raise ImmutableCoreViolationError(f"Symlink component rejected: {cur}")
        if cur == resolved_stop or cur == cur.parent:
            break
        cur = cur.parent


def validate_mutable_artifact_path(
    target_rel_path: str,
    patch_kind: Literal["rule_json", "playbook_md"],
    *,
    repo_root: Path,
) -> Path:
    """Verify target_rel_path lands directly inside artifacts/rules or artifacts/playbooks."""
    raw = target_rel_path.strip()
    if not raw or "\\" in raw or "\x00" in raw or raw.startswith("/"):
        raise ImmutableCoreViolationError(f"Invalid target artifact path: {target_rel_path!r}")

    posix = PurePosixPath(raw)
    if ".." in posix.parts or posix.is_absolute():
        raise ImmutableCoreViolationError(f"Path traversal rejected: {target_rel_path!r}")

    if len(posix.parts) != 3 or posix.parts[0] != "artifacts":
        raise ImmutableCoreViolationError(
            f"Patch target must be directly inside artifacts/rules/ or artifacts/playbooks/: {raw}"
        )

    subdir, filename = posix.parts[1], posix.parts[2]
    if patch_kind == "rule_json":
        if subdir != "rules" or not filename.endswith(".json") or filename.startswith("."):
            raise ImmutableCoreViolationError(
                f"rule_json patch must target artifacts/rules/<name>.json, got: {raw}"
            )
    elif patch_kind == "playbook_md":
        if subdir != "playbooks" or not filename.endswith(".md") or filename.startswith("."):
            raise ImmutableCoreViolationError(
                f"playbook_md patch must target artifacts/playbooks/<name>.md, got: {raw}"
            )
    else:
        raise ImmutableCoreViolationError(f"Unsupported patch_kind: {patch_kind!r}")

    resolved_repo = repo_root.resolve()
    artifacts_dir = resolved_repo / "artifacts"
    trusted_subdir = artifacts_dir / subdir
    candidate = trusted_subdir / filename

    _check_no_symlink_ancestors(candidate, resolved_repo)

    if not trusted_subdir.exists() or not trusted_subdir.is_dir():
        raise ImmutableCoreViolationError(
            f"Trusted artifact subdirectory missing: {trusted_subdir}"
        )

    if candidate.parent.resolve() != trusted_subdir.resolve():
        raise ImmutableCoreViolationError(f"Resolved parent escapes trusted subdir: {raw}")

    if candidate.exists():
        st = os.lstat(candidate)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ImmutableCoreViolationError(f"Target must be a regular file: {raw}")

    return candidate


def snapshot_mutable_artifacts(repo_root: Path) -> ArtifactsSnapshot:
    """Capture raw bytes, SHA-256, and inode/mtime/mode metadata for rules/ and playbooks/."""
    resolved_repo = repo_root.resolve()
    artifacts_root = resolved_repo / "artifacts"
    if artifacts_root.is_symlink() or not artifacts_root.is_dir():
        raise ImmutableCoreViolationError(f"Invalid artifacts directory: {artifacts_root}")

    files: dict[str, ArtifactFileSnapshot] = {}
    for subdir, suffix in (("rules", ".json"), ("playbooks", ".md")):
        folder = artifacts_root / subdir
        if folder.is_symlink() or not folder.is_dir():
            raise ImmutableCoreViolationError(f"Invalid artifact subdir: {folder}")
        for entry in sorted(folder.iterdir(), key=lambda p: p.name):
            if entry.name == ".gitkeep":
                continue
            st = os.lstat(entry)
            if stat.S_ISLNK(st.st_mode):
                raise ImmutableCoreViolationError(
                    f"Symlink found inside mutable artifacts: {entry}"
                )
            if not stat.S_ISREG(st.st_mode):
                raise ImmutableCoreViolationError(
                    f"Non-regular file found inside mutable artifacts: {entry}"
                )
            if not entry.name.endswith(suffix):
                continue
            data = entry.read_bytes()
            rel = f"artifacts/{subdir}/{entry.name}"
            files[rel] = ArtifactFileSnapshot(
                rel_path=rel,
                raw_bytes=data,
                sha256=sha256_bytes(data),
                inode=st.st_ino,
                mtime_ns=st.st_mtime_ns,
                mode=stat.S_IMODE(st.st_mode),
                size=st.st_size,
            )

    rule_files = sorted(k for k in files if k.startswith("artifacts/rules/"))
    if not rule_files:
        rule_files = [str(DEFAULT_RULE_RELATIVE_PATH)]
    rule_bundle = load_rule_bundle(rule_files, base_dir=resolved_repo)
    playbooks = load_playbooks(DEFAULT_PLAYBOOK_RELATIVE_PATHS, base_dir=resolved_repo)

    return ArtifactsSnapshot(
        repo_root=resolved_repo,
        artifacts_root=artifacts_root,
        files=files,
        rule_bundle_hash=rule_bundle.manifest.rule_bundle_hash,
        playbook_hashes=playbooks.hashes,
    )


def create_candidate_workspace(snapshot: ArtifactsSnapshot) -> CandidateWorkspace:
    """Physically copy rules/ and playbooks/ to a fresh system temp directory (no hardlinks)."""
    temp_root = Path(tempfile.mkdtemp(prefix="yasa_candidate_"))
    temp_artifacts = temp_root / "artifacts"
    try:
        (temp_artifacts / "rules").mkdir(parents=True, exist_ok=True)
        (temp_artifacts / "playbooks").mkdir(parents=True, exist_ok=True)
        for rel, file_snap in snapshot.files.items():
            dst = temp_root / rel
            dst.write_bytes(file_snap.raw_bytes)
            if sha256_bytes(dst.read_bytes()) != file_snap.sha256:
                raise OSError(f"Copied candidate file checksum mismatch: {rel}")
    except Exception:
        shutil.rmtree(temp_root, ignore_errors=True)
        raise
    return CandidateWorkspace(temp_root=temp_root, temp_artifacts_root=temp_artifacts)


def make_unified_diff(old_text: str, new_text: str, rel_path: str) -> str:
    return "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )


def propose_candidate_patch(
    benchmark: LoadedBenchmark,
    attributions: Sequence[FailureAttribution],
    *,
    snapshot: ArtifactsSnapshot,
    attempted_keys: set[str] | None = None,
) -> ArtifactPatch | None:
    """Propose at most one minimal, defensive mutable-artifact patch from Train attributions."""
    # Re-verify every attribution case_id belongs strictly to train split!
    case_by_id = {c.case_id: c for c in benchmark.manifest.cases}
    referenced_cases = [case_by_id[a.case_id] for a in attributions if a.case_id in case_by_id]
    if len(referenced_cases) != len(attributions):
        unknown = [a.case_id for a in attributions if a.case_id not in case_by_id]
        raise ValueError(f"Attribution references unknown case_id(s): {unknown}")
    assert_train_cases_only(benchmark, referenced_cases)

    tried = attempted_keys if attempted_keys is not None else set()

    # Priority 1: MISSING_SOURCE_SINK -> add FuncCallTaintSink entry
    for attr in attributions:
        if attr.category != "MISSING_SOURCE_SINK" or not attr.suggested_symbol_or_hint:
            continue
        target = attr.suggested_target_artifact or str(DEFAULT_RULE_RELATIVE_PATH)
        key = f"sink:{target}:{attr.suggested_symbol_or_hint}"
        if key in tried or target not in snapshot.files:
            continue
        case = case_by_id[attr.case_id]
        old_text = snapshot.files[target].raw_bytes.decode("utf-8")
        rules = json.loads(old_text)
        sinks = rules[0].setdefault("sinks", {}).setdefault("FuncCallTaintSink", [])
        if any(item.get("fsig") == attr.suggested_symbol_or_hint for item in sinks):
            continue
        sinks.append(
            {
                "fsig": attr.suggested_symbol_or_hint,
                "args": [0],
                "attribute": case.cwe_tag,
            }
        )
        new_text = json.dumps(rules, ensure_ascii=False, indent=2) + "\n"
        tried.add(key)
        return ArtifactPatch(
            target_rel_path=target,
            patch_kind="rule_json",
            rationale=(
                f"Add missing sink '{attr.suggested_symbol_or_hint}' ({case.cwe_tag}) "
                f"attributed from train case '{attr.case_id}'."
            ),
            new_content=new_text,
            unified_diff=make_unified_diff(old_text, new_text, target),
        )

    # Priority 2: MISSING_SANITIZER -> add TaintSanitizer entry
    for attr in attributions:
        if attr.category != "MISSING_SANITIZER" or not attr.suggested_symbol_or_hint:
            continue
        target = attr.suggested_target_artifact or str(DEFAULT_RULE_RELATIVE_PATH)
        key = f"sanitizer:{target}:{attr.suggested_symbol_or_hint}"
        if key in tried or target not in snapshot.files:
            continue
        old_text = snapshot.files[target].raw_bytes.decode("utf-8")
        rules = json.loads(old_text)
        sans = rules[0].setdefault("sanitizers", {}).setdefault("TaintSanitizer", [])
        if any(item.get("fsig") == attr.suggested_symbol_or_hint for item in sans):
            continue
        sans.append({"fsig": attr.suggested_symbol_or_hint})
        new_text = json.dumps(rules, ensure_ascii=False, indent=2) + "\n"
        tried.add(key)
        return ArtifactPatch(
            target_rel_path=target,
            patch_kind="rule_json",
            rationale=(
                f"Add missing sanitizer '{attr.suggested_symbol_or_hint}' "
                f"attributed from train case '{attr.case_id}'."
            ),
            new_content=new_text,
            unified_diff=make_unified_diff(old_text, new_text, target),
        )

    # Priority 3: PLAYBOOK_MISJUDGMENT -> append focused defensive guidance line
    for attr in attributions:
        if attr.category != "PLAYBOOK_MISJUDGMENT":
            continue
        target = attr.suggested_target_artifact or str(DEFAULT_PLAYBOOK_RELATIVE_PATHS["critic"])
        key = f"playbook:{target}:{attr.case_id}:{attr.failure_type}"
        if key in tried or target not in snapshot.files:
            continue
        old_text = snapshot.files[target].raw_bytes.decode("utf-8")
        if attr.failure_type == "FN":
            addition = (
                "\n- **复核补充**：当切片明确显示不可信外部参数直接流入危险 Sink 且无白名单截断时，"
                "须严格核对源码行号并在证据确凿时给出 `HIGH_CONFIDENCE`。\n"
            )
        else:
            addition = (
                "\n- **反证补充**：当切片通过常量映射、固定白名单或 `Path.resolve()` 边界校验"
                "截断外部输入控制时，须判定为 `FALSE_POSITIVE`。\n"
            )
        new_text = old_text.rstrip("\n") + "\n" + addition
        tried.add(key)
        return ArtifactPatch(
            target_rel_path=target,
            patch_kind="playbook_md",
            rationale=(
                f"Refine defensive triage guidance in {target} based on train "
                f"{attr.failure_type} case '{attr.case_id}'."
            ),
            new_content=new_text,
            unified_diff=make_unified_diff(old_text, new_text, target),
        )

    return None


def _check_defensive_content(patch: ArtifactPatch) -> str | None:
    content = patch.new_content
    if contains_credential_pattern(content):
        return "Candidate patch contains credential-like secret text"
    lower = content.lower()
    for forbidden in _FORBIDDEN_EXPLOIT_MARKERS:
        if forbidden in lower:
            return f"Candidate patch violates defensive boundary ({forbidden})"
    if patch.patch_kind == "playbook_md" and patch.target_rel_path.endswith("critic_v1.md"):
        for required_marker in ("先证伪", "严禁生成", "evidence"):
            if required_marker not in content:
                return f"Critic playbook must retain defensive/citation rule '{required_marker}'"
    return None


def apply_and_precheck_candidate(
    workspace: CandidateWorkspace,
    patch: ArtifactPatch,
    *,
    repo_root: Path,
) -> tuple[bool, str, str | None, dict[str, str] | None]:
    """Apply patch ONLY inside CandidateWorkspace and precheck schema & defensive boundaries."""
    # Validate path against BOTH real repo_root and isolated workspace (raises on violation!)
    validate_mutable_artifact_path(patch.target_rel_path, patch.patch_kind, repo_root=repo_root)
    temp_target = validate_mutable_artifact_path(
        patch.target_rel_path, patch.patch_kind, repo_root=workspace.temp_root
    )

    boundary_err = _check_defensive_content(patch)
    if boundary_err is not None:
        return False, boundary_err, None, None

    temp_target.write_text(patch.new_content, encoding="utf-8")

    # Validate full rule bundle & playbooks inside candidate workspace
    try:
        rule_files = sorted(
            f"artifacts/rules/{p.name}"
            for p in (workspace.temp_artifacts_root / "rules").iterdir()
            if p.is_file() and p.name.endswith(".json")
        )
        rule_bundle = load_rule_bundle(rule_files, base_dir=workspace.temp_root)
        playbooks = load_playbooks(DEFAULT_PLAYBOOK_RELATIVE_PATHS, base_dir=workspace.temp_root)
    except ArtifactValidationError as exc:
        return False, f"Precheck validation failed: {exc}", None, None

    return True, "precheck_passed", rule_bundle.manifest.rule_bundle_hash, playbooks.hashes
