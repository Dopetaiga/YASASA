"""Train-Only Evolution Sandbox and BoundedEvolutionAgent over shared BoundedAgentLoop."""

from __future__ import annotations

import contextlib
import difflib
import json
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..agent import (
    AgentLoopConfig,
    AgentToolObservation,
    AgentTraceStep,
    BoundedAgentLoop,
    VerifierResult,
)
from ..eval.dataset import LoadedBenchmark, export_case_snapshots
from ..eval.models import ArtifactPatch, CvePairCase, FailureAttribution
from ..gateway import TieredModelGateway
from ..languages import JAVASCRIPT_PROFILE, PYTHON_PROFILE, LanguageProfile
from ..runner.staging import StagingView, create_staging_view
from ..security import RedactionError, Redactor
from ..tools.code_tools import (
    MAX_SEARCH_HITS,
    MAX_SEARCH_SNIPPET_CHARS,
    _validate_glob_pattern,
    _validate_int,
    _validate_literal_query,
)
from ..tools.sandbox import (
    DEFAULT_TOOL_TIMEOUT_SECONDS,
    MAX_TOOL_OUTPUT_CHARS,
    SandboxAccessError,
    StagingFileSandbox,
)
from .attribution import HoldoutLeakageError, assert_train_cases_only
from .patcher import (
    ArtifactsSnapshot,
    ImmutableCoreViolationError,
    apply_and_precheck_candidate,
    create_candidate_workspace,
    make_unified_diff,
    validate_mutable_artifact_path,
)

MAX_EVOLUTION_READ_LINES = 120
_EVOLUTION_READONLY_TOOLS: frozenset[str] = frozenset(
    {
        "list_train_case_files",
        "read_train_case_file",
        "read_train_case_diff",
        "read_artifact_file",
        "search_train_case_code",
    }
)


def resolve_case_language_profile(
    case: CvePairCase,
    *,
    fallback: LanguageProfile = PYTHON_PROFILE,
) -> LanguageProfile:
    """Resolve one CvePairCase's YASA LanguageProfile strictly from its own declaration/suffix."""
    if case.language == "python":
        return PYTHON_PROFILE
    if case.language in {"javascript", "typescript"}:
        return JAVASCRIPT_PROFILE
    suffix = Path(case.target_file).suffix.lower()
    if suffix in JAVASCRIPT_PROFILE.source_extensions:
        return JAVASCRIPT_PROFILE
    if suffix in PYTHON_PROFILE.source_extensions:
        return PYTHON_PROFILE
    return fallback


def _normalize_git_repo_identity(repo_url: str | None, manifest_dir: Path) -> str:
    raw = (repo_url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return raw.rstrip("/")
    p = Path(raw)
    resolved = p.resolve() if p.is_absolute() else (manifest_dir / p).resolve()
    return str(resolved)


def verify_manifest_train_holdout_isolation(benchmark: LoadedBenchmark) -> None:
    """Verify full-manifest Train vs Holdout source isolation BEFORE any attribution or LLM call."""
    holdout_cases = [c for c in benchmark.manifest.cases if c.split == "holdout"]
    train_cases = [c for c in benchmark.manifest.cases if c.split == "train"]

    holdout_local_paths: list[Path] = []
    holdout_git_refs: set[tuple[str, str]] = set()
    for hc in holdout_cases:
        if hc.source_kind == "local_dir":
            for raw_ref in (hc.pre_patch_ref, hc.post_patch_ref):
                p = Path(raw_ref)
                holdout_local_paths.append(p if p.is_absolute() else (benchmark.manifest_dir / p))
        else:
            repo_id = _normalize_git_repo_identity(hc.repo_url, benchmark.manifest_dir)
            holdout_git_refs.add((repo_id, hc.pre_patch_ref.strip()))
            holdout_git_refs.add((repo_id, hc.post_patch_ref.strip()))

    for tc in train_cases:
        if tc.source_kind == "local_dir":
            for raw_ref in (tc.pre_patch_ref, tc.post_patch_ref):
                p = Path(raw_ref)
                tp = p if p.is_absolute() else (benchmark.manifest_dir / p)
                for hp in holdout_local_paths:
                    if _paths_overlap(tp, hp):
                        raise HoldoutLeakageError(
                            f"Train case '{tc.case_id}' source overlaps with a Holdout source path"
                        )
        else:
            repo_id = _normalize_git_repo_identity(tc.repo_url, benchmark.manifest_dir)
            if (repo_id, tc.pre_patch_ref.strip()) in holdout_git_refs or (
                repo_id,
                tc.post_patch_ref.strip(),
            ) in holdout_git_refs:
                raise HoldoutLeakageError(
                    f"Train case '{tc.case_id}' Git ref overlaps with a Holdout case"
                )


class StructuredPatchProposal(BaseModel):
    """Minimal structured patch operation submitted via submit_patch_proposal."""

    model_config = ConfigDict(extra="forbid")

    patch_kind: Literal["rule_json", "playbook_md"]
    target_rel_path: str = Field(min_length=1)
    operation: Literal[
        "add_sink",
        "add_sanitizer",
        "update_sink_args",
        "append_guidance",
        "replace_section",
    ]
    rationale: str = Field(min_length=1)
    # Rule JSON operation fields
    fsig: str | None = None
    args: list[int | Literal["*"]] | None = None
    attribute: str | None = None
    # Playbook Markdown operation fields
    section_anchor: str | None = None
    content_block: str | None = None

    @model_validator(mode="after")
    def _validate_operation_fields(self) -> StructuredPatchProposal:
        if self.patch_kind == "rule_json":
            if self.operation not in {"add_sink", "add_sanitizer", "update_sink_args"}:
                raise ValueError(f"Operation '{self.operation}' invalid for rule_json")
            if not self.fsig or not self.fsig.strip():
                raise ValueError("fsig is required for rule_json patch operations")
            if self.operation in {"add_sink", "update_sink_args"}:
                if not self.args:
                    raise ValueError("args is required for add_sink / update_sink_args")
                for a in self.args:
                    if isinstance(a, int) and a < 0:
                        raise ValueError("arg indices must be >= 0")
            if self.operation == "add_sink" and (not self.attribute or not self.attribute.strip()):
                raise ValueError("attribute (CWE tag) is required for add_sink")
        else:
            if self.operation not in {"append_guidance", "replace_section"}:
                raise ValueError(f"Operation '{self.operation}' invalid for playbook_md")
            if not self.content_block or not self.content_block.strip():
                raise ValueError("content_block is required for playbook_md operations")
            if self.operation == "replace_section" and (
                not self.section_anchor or not self.section_anchor.strip()
            ):
                raise ValueError("section_anchor is required for replace_section")
        return self


@dataclass(frozen=True, slots=True)
class ProposalOutcome:
    """Explicit state-machine result from evolution proposal stage."""

    status: Literal[
        "PROPOSED",
        "NO_CANDIDATE",
        "REJECTED_PRECHECK",
        "FALLBACK_NEEDED",
        "BUDGET_EXCEEDED",
    ]
    patch: ArtifactPatch | None = None
    reason: str = ""
    trace: list[AgentTraceStep] = field(default_factory=list)
    attempt_key: str | None = None


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve()
    rb = b.resolve()
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _verify_train_holdout_source_isolation(
    benchmark: LoadedBenchmark,
    train_cases: Sequence[CvePairCase],
) -> list[CvePairCase]:
    """Re-resolve trusted Train cases from manifest and block full-manifest source overlaps."""
    assert_train_cases_only(benchmark, train_cases)
    verify_manifest_train_holdout_isolation(benchmark)

    locked_by_id = {c.case_id: c for c in benchmark.manifest.cases}
    trusted_train: list[CvePairCase] = []
    for case in train_cases:
        locked = locked_by_id.get(case.case_id)
        if locked is None or locked.split != "train":
            raise HoldoutLeakageError(f"Case '{case.case_id}' is not a locked train case")
        if (
            locked.source_kind != case.source_kind
            or locked.pre_patch_ref != case.pre_patch_ref
            or locked.post_patch_ref != case.post_patch_ref
            or locked.repo_url != case.repo_url
        ):
            raise HoldoutLeakageError(
                f"Case '{case.case_id}' source metadata diverged from locked manifest"
            )
        trusted_train.append(locked)

    return trusted_train


class TrainOnlyEvolutionSandbox:
    """Physically isolated read-only sandbox mounting ONLY authorized Train cases & snapshot."""

    def __init__(
        self,
        benchmark: LoadedBenchmark,
        train_cases: Sequence[CvePairCase],
        snapshot: ArtifactsSnapshot,
        *,
        profile: LanguageProfile = PYTHON_PROFILE,
        git_bin: str | None = None,
        redact_text: Callable[[str], str] | None = None,
        timeout_seconds: float = DEFAULT_TOOL_TIMEOUT_SECONDS,
    ) -> None:
        self._trusted_cases = _verify_train_holdout_source_isolation(benchmark, train_cases)
        self._benchmark = benchmark
        self._snapshot = snapshot
        self._profile = profile
        self._git_bin = git_bin
        self._redact = redact_text or Redactor(()).text
        self._timeout_seconds = timeout_seconds
        self._stack = contextlib.ExitStack()
        self._case_sandboxes: dict[str, dict[str, StagingFileSandbox]] = {}
        self._entered = False

    def __enter__(self) -> TrainOnlyEvolutionSandbox:
        self._entered = True
        try:
            for case in self._trusted_cases:
                if case.source_kind == "local_dir":
                    pre_raw = Path(case.pre_patch_ref)
                    post_raw = Path(case.post_patch_ref)
                    pre_src = (
                        pre_raw
                        if pre_raw.is_absolute()
                        else (self._benchmark.manifest_dir / pre_raw)
                    )
                    post_src = (
                        post_raw
                        if post_raw.is_absolute()
                        else (self._benchmark.manifest_dir / post_raw)
                    )
                else:
                    snap = self._stack.enter_context(
                        export_case_snapshots(
                            case,
                            manifest_dir=self._benchmark.manifest_dir,
                            offline=True,
                            git_bin=self._git_bin,
                        )
                    )
                    pre_src, post_src = snap.pre_dir, snap.post_dir

                case_profile = resolve_case_language_profile(case, fallback=self._profile)
                pre_stage: StagingView = self._stack.enter_context(
                    create_staging_view(
                        pre_src,
                        include_subdirs=case.include_subdirs,
                        allowed_extensions=case_profile.source_extensions,
                    )
                )
                post_stage: StagingView = self._stack.enter_context(
                    create_staging_view(
                        post_src,
                        include_subdirs=case.include_subdirs,
                        allowed_extensions=case_profile.source_extensions,
                    )
                )
                self._case_sandboxes[case.case_id] = {
                    "pre": StagingFileSandbox(
                        pre_stage.staging_dir,
                        pre_stage.model_accessible_files,
                        timeout_seconds=self._timeout_seconds,
                    ),
                    "post": StagingFileSandbox(
                        post_stage.staging_dir,
                        post_stage.model_accessible_files,
                        timeout_seconds=self._timeout_seconds,
                    ),
                }
        except Exception:
            self._stack.close()
            self._case_sandboxes.clear()
            raise
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stack.close()
        self._case_sandboxes.clear()

    @property
    def mounted_case_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._case_sandboxes))

    def _get_case_sandbox(self, case_id: object, version: object) -> StagingFileSandbox:
        if not isinstance(case_id, str) or case_id not in self._case_sandboxes:
            raise SandboxAccessError(
                "DENIED_POLICY",
                "Requested case_id is not mounted in the Train-Only sandbox",
            )
        if version not in {"pre", "post"}:
            raise SandboxAccessError("INVALID_ARGUMENT", "version must be 'pre' or 'post'")
        return self._case_sandboxes[case_id][str(version)]

    def execute_readonly(
        self,
        *,
        step_index: int,
        tool_call_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> AgentToolObservation:
        del tool_call_id
        t0 = time.monotonic()
        deadline = t0 + self._timeout_seconds
        target_path: str | None = None
        line_range: str | None = None
        item_count = 0
        truncated = False

        try:
            if tool_name == "list_train_case_files":
                sb = self._get_case_sandbox(
                    arguments.get("case_id"), arguments.get("version", "pre")
                )
                files = list(sb.sorted_files[:50])
                truncated = len(sb.sorted_files) > 50
                item_count = len(files)
                payload: dict[str, Any] = {
                    "ok": True,
                    "status_code": "TRUNCATED" if truncated else "OK",
                    "case_id": arguments["case_id"],
                    "version": arguments.get("version", "pre"),
                    "files": files,
                    "truncated": truncated,
                }
            elif tool_name == "read_train_case_file":
                sb = self._get_case_sandbox(
                    arguments.get("case_id"), arguments.get("version", "pre")
                )
                raw_path = arguments.get("file_path")
                if not isinstance(raw_path, str):
                    raise SandboxAccessError("INVALID_ARGUMENT", "file_path must be string")
                start_line = arguments.get("start_line", 1)
                end_line = arguments.get("end_line", start_line + 80)
                if type(start_line) is not int or type(end_line) is not int or start_line < 1:
                    raise SandboxAccessError("INVALID_ARGUMENT", "invalid line range")
                if end_line < start_line:
                    raise SandboxAccessError("INVALID_ARGUMENT", "end_line < start_line")
                if end_line - start_line + 1 > MAX_EVOLUTION_READ_LINES:
                    end_line = start_line + MAX_EVOLUTION_READ_LINES - 1
                    truncated = True
                norm, text, _ = sb.read_text(raw_path, deadline=deadline)
                lines = text.splitlines()
                clamped_end = min(end_line, len(lines))
                numbered = "\n".join(
                    f"L{ln:04d}: {lines[ln - 1]}"
                    for ln in range(start_line, clamped_end + 1)
                    if 1 <= ln <= len(lines)
                )
                if len(numbered) > MAX_TOOL_OUTPUT_CHARS - 200:
                    numbered = numbered[: MAX_TOOL_OUTPUT_CHARS - 200] + "\n...[truncated]..."
                    truncated = True
                target_path = norm
                line_range = f"{start_line}-{clamped_end}"
                item_count = max(0, clamped_end - start_line + 1)
                payload = {
                    "ok": True,
                    "status_code": "TRUNCATED" if truncated else "OK",
                    "file_path": norm,
                    "content": numbered,
                    "truncated": truncated,
                }
            elif tool_name == "read_train_case_diff":
                sb_pre = self._get_case_sandbox(arguments.get("case_id"), "pre")
                sb_post = self._get_case_sandbox(arguments.get("case_id"), "post")
                raw_path = arguments.get("file_path")
                if not isinstance(raw_path, str):
                    raise SandboxAccessError("INVALID_ARGUMENT", "file_path must be string")
                norm_pre, pre_text, _ = sb_pre.read_text(raw_path, deadline=deadline)
                _, post_text, _ = sb_post.read_text(raw_path, deadline=deadline)
                diff_text = "".join(
                    difflib.unified_diff(
                        pre_text.splitlines(keepends=True),
                        post_text.splitlines(keepends=True),
                        fromfile=f"pre/{norm_pre}",
                        tofile=f"post/{norm_pre}",
                    )
                )
                if len(diff_text) > MAX_TOOL_OUTPUT_CHARS - 200:
                    diff_text = diff_text[: MAX_TOOL_OUTPUT_CHARS - 200] + "\n...[truncated]..."
                    truncated = True
                target_path = norm_pre
                item_count = len(diff_text.splitlines())
                payload = {
                    "ok": True,
                    "status_code": "TRUNCATED" if truncated else "OK",
                    "file_path": norm_pre,
                    "diff": diff_text,
                    "truncated": truncated,
                }
            elif tool_name == "read_artifact_file":
                raw_rel = arguments.get("rel_path")
                if not isinstance(raw_rel, str) or raw_rel not in self._snapshot.files:
                    raise SandboxAccessError(
                        "DENIED_POLICY",
                        "Artifact path must be an existing mutable file in artifacts/rules or "
                        "artifacts/playbooks",
                    )
                start_line = arguments.get("start_line", 1)
                end_line = arguments.get("end_line", start_line + 80)
                if type(start_line) is not int or type(end_line) is not int or start_line < 1:
                    raise SandboxAccessError("INVALID_ARGUMENT", "invalid line range")
                if end_line < start_line:
                    raise SandboxAccessError("INVALID_ARGUMENT", "end_line < start_line")
                if end_line - start_line + 1 > MAX_EVOLUTION_READ_LINES:
                    end_line = start_line + MAX_EVOLUTION_READ_LINES - 1
                    truncated = True
                text = self._snapshot.files[raw_rel].raw_bytes.decode("utf-8", errors="replace")
                lines = text.splitlines()
                clamped_end = min(end_line, len(lines))
                numbered = "\n".join(
                    f"L{ln:04d}: {lines[ln - 1]}"
                    for ln in range(start_line, clamped_end + 1)
                    if 1 <= ln <= len(lines)
                )
                if len(numbered) > MAX_TOOL_OUTPUT_CHARS - 200:
                    numbered = numbered[: MAX_TOOL_OUTPUT_CHARS - 200] + "\n...[truncated]..."
                    truncated = True
                target_path = raw_rel
                line_range = f"{start_line}-{clamped_end}"
                item_count = max(0, clamped_end - start_line + 1)
                payload = {
                    "ok": True,
                    "status_code": "TRUNCATED" if truncated else "OK",
                    "rel_path": raw_rel,
                    "content": numbered,
                    "truncated": truncated,
                }
            elif tool_name == "search_train_case_code":
                sb = self._get_case_sandbox(
                    arguments.get("case_id"), arguments.get("version", "pre")
                )
                query = _validate_literal_query(arguments.get("query"))
                path_glob = _validate_glob_pattern(arguments.get("path_glob"))
                raw_cs = arguments.get("case_sensitive", True)
                if type(raw_cs) is not bool:
                    raise SandboxAccessError("INVALID_ARGUMENT", "case_sensitive must be a boolean")
                max_hits = _validate_int(
                    arguments.get("max_hits", MAX_SEARCH_HITS),
                    "max_hits",
                    minimum=1,
                    maximum=MAX_SEARCH_HITS,
                )
                needle = query if raw_cs else query.lower()
                files = sb.filter_accessible_files(pattern=path_glob)
                hits: list[dict[str, Any]] = []
                scanned_bytes = 0
                scanned_files = 0
                for rel in files:
                    sb.check_deadline(deadline)
                    remaining_bytes = sb.max_scan_bytes - scanned_bytes
                    if scanned_files >= sb.max_scan_files or remaining_bytes <= 0:
                        truncated = True
                        break
                    try:
                        _, text, nbytes = sb.read_text(
                            rel,
                            deadline=deadline,
                            max_remaining_scan_bytes=remaining_bytes,
                        )
                    except SandboxAccessError as exc:
                        if exc.status_code == "SCAN_BUDGET_EXCEEDED":
                            truncated = True
                            break
                        raise
                    scanned_files += 1
                    scanned_bytes += nbytes
                    for idx, line in enumerate(text.splitlines(), start=1):
                        haystack = line if raw_cs else line.lower()
                        if needle in haystack:
                            hits.append(
                                {
                                    "file_path": rel,
                                    "line": idx,
                                    "snippet": (
                                        f"L{idx:04d}: {line.strip()[:MAX_SEARCH_SNIPPET_CHARS]}"
                                    ),
                                }
                            )
                            if len(hits) >= max_hits:
                                truncated = True
                                break
                    if len(hits) >= max_hits:
                        break
                item_count = len(hits)
                payload = {
                    "ok": True,
                    "status_code": "TRUNCATED" if truncated else "OK",
                    "case_id": arguments["case_id"],
                    "version": arguments.get("version", "pre"),
                    "query": query,
                    "scanned_files": scanned_files,
                    "hits": hits,
                    "truncated": truncated,
                }
            else:
                raise SandboxAccessError("INVALID_ARGUMENT", f"Unsupported tool: {tool_name}")

            elapsed = max(0, int((time.monotonic() - t0) * 1000))
            serialized = self._redact(json.dumps(payload, ensure_ascii=False))
            if len(serialized) > MAX_TOOL_OUTPUT_CHARS:
                truncated = True
                serialized = self._redact(
                    json.dumps(
                        {
                            "ok": True,
                            "status_code": "TRUNCATED",
                            "truncated": True,
                            "excerpt": serialized[: MAX_TOOL_OUTPUT_CHARS - 200],
                        },
                        ensure_ascii=False,
                    )
                )
            return AgentToolObservation(
                observation_json=serialized,
                trace_step=AgentTraceStep(
                    step_index=step_index,
                    tool_name=tool_name,
                    target_path=target_path,
                    line_range=line_range,
                    ok=True,
                    status_code="TRUNCATED" if truncated else "OK",
                    item_count=item_count,
                    truncated=truncated,
                    elapsed_ms=elapsed,
                ),
            )
        except SandboxAccessError as exc:
            elapsed = max(0, int((time.monotonic() - t0) * 1000))
            err_json = self._redact(
                json.dumps(
                    {"ok": False, "status_code": exc.status_code, "error": str(exc)},
                    ensure_ascii=False,
                )
            )
            return AgentToolObservation(
                observation_json=err_json,
                trace_step=AgentTraceStep(
                    step_index=step_index,
                    tool_name=tool_name,
                    target_path=target_path,
                    ok=False,
                    status_code=exc.status_code,
                    elapsed_ms=elapsed,
                ),
            )


def get_evolution_tool_schemas(*, include_readonly: bool = True) -> list[dict[str, Any]]:
    """Return standard OpenAI tool schemas for BoundedEvolutionAgent."""
    readonly: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "list_train_case_files",
                "description": "List authorized source files for one Train case (pre or post).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "case_id": {"type": "string"},
                        "version": {"type": "string", "enum": ["pre", "post"]},
                    },
                    "required": ["case_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_train_case_file",
                "description": "Read numbered lines from an authorized Train case source file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "case_id": {"type": "string"},
                        "version": {"type": "string", "enum": ["pre", "post"]},
                        "file_path": {"type": "string"},
                        "start_line": {"type": "integer", "minimum": 1},
                        "end_line": {"type": "integer", "minimum": 1},
                    },
                    "required": ["case_id", "file_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_train_case_diff",
                "description": "Read pre-vs-post unified diff for an authorized Train case file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "case_id": {"type": "string"},
                        "file_path": {"type": "string"},
                    },
                    "required": ["case_id", "file_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_artifact_file",
                "description": "Read mutable rule JSON or playbook Markdown from current snapshot.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "rel_path": {"type": "string"},
                        "start_line": {"type": "integer", "minimum": 1},
                        "end_line": {"type": "integer", "minimum": 1},
                    },
                    "required": ["rel_path"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_train_case_code",
                "description": (
                    "Search an authorized Train case (pre or post) using exact literal substring "
                    "matching (no regex) to locate call sites, definitions, or guards."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "case_id": {"type": "string"},
                        "version": {"type": "string", "enum": ["pre", "post"]},
                        "query": {"type": "string", "minLength": 2, "maxLength": 128},
                        "path_glob": {"type": ["string", "null"]},
                        "case_sensitive": {"type": "boolean"},
                        "max_hits": {"type": "integer", "minimum": 1, "maximum": 20},
                    },
                    "required": ["case_id", "query"],
                },
            },
        },
    ]
    submit: dict[str, Any] = {
        "type": "function",
        "function": {
            "name": "submit_patch_proposal",
            "description": (
                "Submit a single minimal structured patch operation for an authorized file "
                "under artifacts/rules/*.json or artifacts/playbooks/*.md."
            ),
            "parameters": StructuredPatchProposal.model_json_schema(),
        },
    }
    return [*readonly, submit] if include_readonly else [submit]


def attempt_key_for_proposal(proposal: StructuredPatchProposal) -> str:
    if proposal.patch_kind == "rule_json":
        return f"{proposal.operation}:{proposal.target_rel_path}:{proposal.fsig}:{proposal.args}"
    anchor = proposal.section_anchor or "append"
    return f"{proposal.operation}:{proposal.target_rel_path}:{anchor}:{proposal.content_block[:48]}"


def synthesize_artifact_patch(
    proposal: StructuredPatchProposal,
    snapshot: ArtifactsSnapshot,
    *,
    repo_root: Path,
) -> ArtifactPatch:
    """Deterministically synthesize full new_content & unified_diff from structured op."""
    validate_mutable_artifact_path(
        proposal.target_rel_path, proposal.patch_kind, repo_root=repo_root
    )
    if proposal.target_rel_path not in snapshot.files:
        raise ValueError(f"Target artifact not present in snapshot: {proposal.target_rel_path}")

    old_text = snapshot.files[proposal.target_rel_path].raw_bytes.decode("utf-8")

    if proposal.patch_kind == "rule_json":
        rules = json.loads(old_text)
        if not isinstance(rules, list) or not rules or not isinstance(rules[0], dict):
            raise ValueError("Target rule JSON must be a non-empty list of rule objects")
        entry = rules[0]
        fsig = (proposal.fsig or "").strip()
        if proposal.operation == "add_sink":
            sinks = entry.setdefault("sinks", {}).setdefault("FuncCallTaintSink", [])
            if any(isinstance(i, dict) and i.get("fsig") == fsig for i in sinks):
                raise ValueError(f"Sink '{fsig}' already exists in {proposal.target_rel_path}")
            sinks.append(
                {
                    "fsig": fsig,
                    "args": list(proposal.args or [0]),
                    "attribute": (proposal.attribute or "").strip(),
                }
            )
        elif proposal.operation == "update_sink_args":
            sinks = entry.setdefault("sinks", {}).setdefault("FuncCallTaintSink", [])
            updated = False
            for item in sinks:
                if isinstance(item, dict) and item.get("fsig") == fsig:
                    item["args"] = list(proposal.args or [0])
                    if proposal.attribute:
                        item["attribute"] = proposal.attribute.strip()
                    updated = True
                    break
            if not updated:
                raise ValueError(f"Sink '{fsig}' not found for update_sink_args")
        elif proposal.operation == "add_sanitizer":
            sans = entry.setdefault("sanitizers", {}).setdefault("TaintSanitizer", [])
            if any(isinstance(i, dict) and i.get("fsig") == fsig for i in sans):
                raise ValueError(f"Sanitizer '{fsig}' already exists in {proposal.target_rel_path}")
            sans.append({"fsig": fsig})
        new_text = json.dumps(rules, ensure_ascii=False, indent=2) + "\n"
    else:
        block = (proposal.content_block or "").strip()
        if proposal.operation == "append_guidance":
            new_text = old_text.rstrip("\n") + "\n\n" + block + "\n"
        else:
            anchor = (proposal.section_anchor or "").strip()
            pattern = re.compile(rf"(?ms)^({re.escape(anchor)}[^\n]*\n)(.*?)(?=^##\s|\Z)")
            if not pattern.search(old_text):
                raise ValueError(f"section_anchor '{anchor}' not found in playbook")
            new_text = pattern.sub(rf"\1{block}\n\n", old_text, count=1)

    if new_text == old_text:
        raise ValueError("Synthesized patch produces zero diff")

    return ArtifactPatch(
        target_rel_path=proposal.target_rel_path,
        patch_kind=proposal.patch_kind,
        rationale=proposal.rationale,
        new_content=new_text,
        unified_diff=make_unified_diff(old_text, new_text, proposal.target_rel_path),
    )


class BoundedEvolutionAgent:
    """Train-Only Bounded Agent persona proposing minimal structured artifact patches."""

    def __init__(
        self,
        gateway: TieredModelGateway,
        *,
        max_steps: int = 6,
        max_readonly_calls_per_turn: int = 8,
    ) -> None:
        if max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        if not 1 <= max_readonly_calls_per_turn <= 16:
            raise ValueError("max_readonly_calls_per_turn must be between 1 and 16")
        self.gateway = gateway
        self.max_steps = max_steps
        self.max_readonly_calls_per_turn = max_readonly_calls_per_turn

    def propose(
        self,
        benchmark: LoadedBenchmark,
        attributions: Sequence[FailureAttribution],
        snapshot: ArtifactsSnapshot,
        attempted_keys: set[str],
        *,
        repo_root: Path,
        profile: LanguageProfile = PYTHON_PROFILE,
        git_bin: str | None = None,
    ) -> ProposalOutcome:
        actionable = [a for a in attributions if a.category != "YASA_ENGINE_GAP"]
        if not actionable:
            return ProposalOutcome(
                status="NO_CANDIDATE",
                reason="No actionable non-engine-gap train failures remaining",
            )

        case_by_id = {c.case_id: c for c in benchmark.manifest.cases}
        referenced_cases: list[CvePairCase] = []
        seen_cids: set[str] = set()
        for attr in actionable:
            case = case_by_id.get(attr.case_id)
            if case is None:
                raise HoldoutLeakageError(
                    f"Attribution references unknown case_id '{attr.case_id}'"
                )
            if attr.case_id not in seen_cids:
                seen_cids.add(attr.case_id)
                referenced_cases.append(case)

        # Verify Train-Only + source overlap isolation BEFORE any LLM call
        with TrainOnlyEvolutionSandbox(
            benchmark,
            referenced_cases,
            snapshot,
            profile=profile,
            git_bin=git_bin,
            redact_text=self.gateway.redact_text,
        ) as sandbox:
            attr_lines = [
                f"- case_id={a.case_id} | failure={a.failure_type} | category={a.category} | "
                f"target={a.suggested_target_artifact} | hint={a.suggested_symbol_or_hint} | "
                f"summary={a.summary}"
                for a in actionable
            ]
            available_artifacts = sorted(snapshot.files.keys())
            initial_messages = [
                {
                    "role": "user",
                    "content": (
                        "You are a defensive static-analysis rule/playbook evolution agent.\n"
                        f"Active language: {profile.name} (default rule: "
                        f"{profile.default_rule_rel_path.as_posix()}).\n"
                        f"Available mutable artifacts: {', '.join(available_artifacts)}.\n"
                        f"Mounted Train cases: {', '.join(sandbox.mounted_case_ids)}.\n\n"
                        "## Actionable Train Failures\n"
                        + "\n".join(attr_lines)
                        + "\n\n## Instructions\n"
                        f"- Inspect the failing Train case(s) and mutable artifact(s) in <= "
                        f"{self.max_steps} turns using read-only tools (max "
                        f"{self.max_readonly_calls_per_turn} read-only calls per "
                        "turn; never mix `submit_patch_proposal` with read-only tools).\n"
                        "- Infer exact sink argument indices (e.g. args=[1] when the second "
                        "parameter is tainted), missing sanitizers, or defensive playbook rules.\n"
                        "- Never generate exploit payloads or credentials; never modify src/.\n"
                        "- Submit ONE minimal structured patch via `submit_patch_proposal`.\n"
                    ),
                }
            ]

            def _handle_readonly(
                step_index: int,
                call_id: str,
                tool_name: str,
                arguments: dict[str, Any],
            ) -> AgentToolObservation:
                return sandbox.execute_readonly(
                    step_index=step_index,
                    tool_call_id=call_id,
                    tool_name=tool_name,
                    arguments=arguments,
                )

            def _verify_proposal(
                proposal: StructuredPatchProposal,
            ) -> VerifierResult[tuple[ArtifactPatch, str]]:
                key = attempt_key_for_proposal(proposal)
                if key in attempted_keys:
                    return VerifierResult(
                        passed=False,
                        failures=(f"Duplicate proposal already attempted: {key}",),
                        failure_status_code="DUPLICATE_PROPOSAL",
                    )
                try:
                    patch = synthesize_artifact_patch(proposal, snapshot, repo_root=repo_root)
                except (ImmutableCoreViolationError, ValueError, KeyError) as exc:
                    return VerifierResult(
                        passed=False,
                        failures=(str(exc),),
                        failure_status_code="PRECHECK_FAILED",
                    )
                with create_candidate_workspace(snapshot) as ws:
                    try:
                        ok, reason, _rh, _ph = apply_and_precheck_candidate(
                            ws, patch, repo_root=repo_root
                        )
                    except ImmutableCoreViolationError as exc:
                        return VerifierResult(
                            passed=False,
                            failures=(f"immutable_core_violation: {exc}",),
                            failure_status_code="IMMUTABLE_CORE_VIOLATION",
                        )
                if not ok:
                    return VerifierResult(
                        passed=False,
                        failures=(reason,),
                        failure_status_code="PRECHECK_FAILED",
                    )
                return VerifierResult(passed=True, data=(patch, key), item_count=1)

            tools_all = tuple(get_evolution_tool_schemas(include_readonly=True))
            tools_term = tuple(get_evolution_tool_schemas(include_readonly=False))
            loop = BoundedAgentLoop(
                self.gateway,
                AgentLoopConfig(
                    tier="strong",
                    max_steps=self.max_steps,
                    readonly_tool_names=_EVOLUTION_READONLY_TOOLS,
                    terminal_tool_name="submit_patch_proposal",
                    terminal_schema=StructuredPatchProposal,
                    tools_all=tools_all,
                    tools_terminal_only=tools_term,
                    temperature=0.0,
                    final_step_tool_choice={
                        "type": "function",
                        "function": {"name": "submit_patch_proposal"},
                    },
                    max_verifier_repairs=1,
                    max_readonly_calls_per_turn=self.max_readonly_calls_per_turn,
                ),
            )

            try:
                out = loop.run(
                    initial_messages=initial_messages,
                    readonly_handler=_handle_readonly,
                    verifier_hook=_verify_proposal,
                )
            except RedactionError:
                raise

        if out.terminated_reason == "SUBMITTED" and out.verifier_data is not None:
            patch, key = out.verifier_data
            attempted_keys.add(key)
            return ProposalOutcome(
                status="PROPOSED",
                patch=patch,
                reason="agent_proposed_structured_patch",
                trace=out.trace,
                attempt_key=key,
            )
        if out.terminated_reason == "BUDGET_EXCEEDED":
            return ProposalOutcome(
                status="BUDGET_EXCEEDED",
                reason=out.error_reason or "Budget exceeded during evolution agent",
                trace=out.trace,
            )
        if out.terminated_reason == "VERIFIER_FAILED":
            # Policy/precheck violation MUST NOT silently fall back to deterministic proposer!
            return ProposalOutcome(
                status="REJECTED_PRECHECK",
                reason=out.error_reason or "Evolution proposal rejected by precheck verifier",
                trace=out.trace,
            )
        # Normal non-convergence (MAX_STEPS_EXCEEDED / PROTOCOL_ERROR / GATEWAY_ERROR)
        return ProposalOutcome(
            status="FALLBACK_NEEDED",
            reason=(
                out.error_reason or f"Evolution agent did not converge ({out.terminated_reason})"
            ),
            trace=out.trace,
        )
