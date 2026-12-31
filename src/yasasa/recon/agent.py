"""Bounded Stage 0 repository reconnaissance agent using immutable BoundedAgentLoop."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..agent import (
    AGENT_LOOP_VERSION,
    AgentLoopConfig,
    AgentToolObservation,
    AgentTraceStep,
    BoundedAgentLoop,
    VerifierResult,
)
from ..artifacts import ArtifactValidationError, RuleBundle
from ..gateway import CacheContext, TieredModelGateway
from ..models import combined_sha256, json_sha256
from ..runner.staging import ACCESS_POLICY_VERSION, StagingView
from ..security import (
    REDACTION_POLICY_VERSION,
    RedactionError,
    contains_unredacted_credential,
    redact_log_text,
)
from ..tools import TOOL_IMPL_VERSION, StagingFileSandbox, ToolDispatcher, get_openai_tool_schemas
from .manifest import (
    ProjectManifestReader,
    discover_manifest_files,
    get_read_project_manifest_schema,
)
from .schemas import (
    MAX_OVERLAY_BYTES,
    RULE_OVERLAY_SCHEMA_VERSION,
    OverlayLanguage,
    RuleOverlay,
    RuleOverlayStatus,
    RuleOverlaySubmission,
)
from .verifier import RuleOverlayVerifier

DEFAULT_RECON_PLAYBOOK_RELATIVE_PATH = Path("artifacts/playbooks/recon_v1.md")

_BASE_RECON_READONLY_TOOLS: frozenset[str] = frozenset(
    {
        "read_file_lines",
        "read_symbol_definition",
        "find_references",
        "list_repo_files",
        "search_code",
        "read_project_manifest",
    }
)


def load_recon_playbook(
    playbook_path: str | Path | None = None,
    *,
    base_dir: Path | None = None,
) -> tuple[str, str]:
    """Load the optional Stage 0 recon playbook without altering DEFAULT_PLAYBOOK_RELATIVE_PATHS."""
    raw = Path(playbook_path) if playbook_path is not None else DEFAULT_RECON_PLAYBOOK_RELATIVE_PATH
    path = raw.expanduser()
    if not path.is_absolute() and base_dir is not None:
        path = base_dir / path
    if not path.is_file():
        raise ArtifactValidationError(f"Recon playbook not found: {path}")
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ArtifactValidationError(f"Failed to read recon playbook {path}: {exc}") from exc
    if not content.strip():
        raise ArtifactValidationError(f"Recon playbook is empty: {path}")
    normalized = content.replace("\r\n", "\n").encode("utf-8")
    return content, hashlib.sha256(normalized).hexdigest()


def _submit_rule_overlay_schema() -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": "submit_rule_overlay",
            "description": (
                "Submit the verified run-scoped rule_overlay_v1 delta (sources, sinks, "
                "sanitizers, entrypoints) anchored to exact source file lines. "
                "Caps: sources<=20, sinks<=30, sanitizers<=20, entrypoints<=20, total<=60."
            ),
            "parameters": RuleOverlaySubmission.model_json_schema(),
        },
    }


def _summarize_base_rules(base_bundle: RuleBundle) -> dict[str, Any]:
    checkers: list[str] = []
    sources: list[str] = []
    sinks: list[str] = []
    sanitizers: list[str] = []
    for entry in base_bundle.merged_rules:
        for cid in entry.get("checkerIds", ()):
            if isinstance(cid, str) and cid not in checkers:
                checkers.append(cid)
        for items in (entry.get("sources") or {}).values():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        sources.append(item["path"])
        for items in (entry.get("sinks") or {}).values():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and isinstance(item.get("fsig"), str):
                        sinks.append(item["fsig"])
        for items in (entry.get("sanitizers") or {}).values():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and isinstance(item.get("fsig"), str):
                        sanitizers.append(item["fsig"])
    return {
        "checker_ids": checkers,
        "sources": sorted(dict.fromkeys(sources)),
        "sinks": sorted(dict.fromkeys(sinks)),
        "sanitizers": sorted(dict.fromkeys(sanitizers)),
    }


@dataclass(frozen=True, slots=True)
class ReconOutcome:
    status: RuleOverlayStatus
    overlay: RuleOverlay | None
    fallback_reason: str | None = None
    cache_hit: bool = False
    budget_tripped: bool = False
    elapsed_ms: int = 0
    attempted_turns: int = 0
    model_used: str | None = None
    verifier_rejected_once: bool = False
    trace: tuple[AgentTraceStep, ...] = ()


class BoundedRepoReconAgent:
    """Bounded read-only Stage 0 reconnaissance agent producing rule_overlay_v1."""

    def __init__(
        self,
        gateway: TieredModelGateway,
        *,
        verifier: RuleOverlayVerifier | None = None,
        max_steps: int = 6,
        max_readonly_calls_per_turn: int = 8,
        max_output_tokens: int | None = None,
        include_entrypoints: bool = False,
    ) -> None:
        if not 1 <= max_steps <= 12:
            raise ValueError("recon_max_steps must be between 1 and 12")
        if not 1 <= max_readonly_calls_per_turn <= 16:
            raise ValueError("max_readonly_calls_per_turn must be between 1 and 16")
        self.gateway = gateway
        self.verifier = verifier or RuleOverlayVerifier(line_tolerance=2)
        self.max_steps = max_steps
        self.max_readonly_calls_per_turn = max_readonly_calls_per_turn
        self.max_output_tokens = max_output_tokens
        self.include_entrypoints = include_entrypoints

    def _build_overlay(
        self,
        submission: RuleOverlaySubmission,
        *,
        language: OverlayLanguage,
        checker_ids: Sequence[str],
        repo_fingerprint: str,
        base_rule_bundle_hash: str,
        model_used: str | None,
    ) -> RuleOverlay:
        return RuleOverlay(
            schema_version=RULE_OVERLAY_SCHEMA_VERSION,
            language=language,
            checker_ids=list(dict.fromkeys(checker_ids)),
            repo_fingerprint=repo_fingerprint,
            base_rule_bundle_hash=base_rule_bundle_hash,
            model_used=self.gateway.redact_text(model_used) if model_used is not None else None,
            sources=submission.sources,
            sinks=submission.sinks,
            sanitizers=submission.sanitizers,
            entrypoints=submission.entrypoints,
        )

    def _build_cache_key(
        self,
        *,
        language: OverlayLanguage,
        checker_ids: Sequence[str],
        repo_fingerprint: str,
        base_rule_bundle_hash: str,
        playbook_hash: str,
        manifest_files: Sequence[str],
        initial_messages: Sequence[dict[str, str]],
        tools_all: Sequence[dict[str, Any]],
    ) -> tuple[str | None, str | None]:
        routes = self.gateway.routes_for_tier("strong")
        if not routes:
            return None, None
        primary = routes[0]
        ep_identity = self.gateway.endpoint_identity(primary)
        model_label = self.gateway.redact_text(primary.model)
        cache_ctx = CacheContext(
            repo_fingerprint=repo_fingerprint,
            rule_bundle_hash=base_rule_bundle_hash,
            finding_id=RULE_OVERLAY_SCHEMA_VERSION,
            stage="RULE_RECON",
            playbook_hash=playbook_hash,
            schema_version=RULE_OVERLAY_SCHEMA_VERSION,
        )
        manifest_digest = json_sha256(list(manifest_files))
        hash_parts: list[Any] = [
            AGENT_LOOP_VERSION,
            TOOL_IMPL_VERSION,
            ACCESS_POLICY_VERSION,
            REDACTION_POLICY_VERSION,
            language,
            list(dict.fromkeys(checker_ids)),
            manifest_digest,
            self.max_steps,
            self.max_readonly_calls_per_turn,
            self.gateway.effective_output_limit(self.max_output_tokens),
            primary.reasoning_effort,
            tools_all,
            [
                {"role": m["role"], "content": self.gateway.redact_text(m["content"])}
                for m in initial_messages
            ],
        ]
        if self.include_entrypoints:
            hash_parts.append({"include_entrypoints": True})
        params_digest = combined_sha256(*hash_parts)
        return cache_ctx.key(ep_identity, params_digest), model_label

    def run(
        self,
        *,
        staging: StagingView,
        sandbox: StagingFileSandbox,
        base_bundle: RuleBundle,
        language: OverlayLanguage,
        playbook_text: str,
        playbook_hash: str,
    ) -> ReconOutcome:
        """Execute bounded Stage 0 recon; RedactionError always propagates Fail-Closed."""
        started = time.monotonic_ns()

        def _elapsed() -> int:
            return (time.monotonic_ns() - started) // 1_000_000

        # 1. Gracefully fall back if no strong endpoint is configured
        if not self.gateway.routes_for_tier("strong"):
            return ReconOutcome(
                status="FALLBACK_BASE",
                overlay=None,
                fallback_reason="NO_STRONG_ENDPOINT",
                elapsed_ms=_elapsed(),
            )

        base_summary = _summarize_base_rules(base_bundle)
        checker_ids = base_summary["checker_ids"] or [
            "taint_flow_python_input" if language == "python" else "taint_flow_js_input"
        ]
        base_hash = base_bundle.manifest.rule_bundle_hash

        # 2. Discover allowlisted project manifests (isolated from model_accessible_files)
        manifest_files = discover_manifest_files(
            staging.staging_dir,
            skipped_symlinks=staging.skipped_symlinks,
            model_excluded_reasons=staging.model_excluded_reasons,
        )
        manifest_reader = ProjectManifestReader(staging.staging_dir, manifest_files)

        det_tools = get_openai_tool_schemas(
            include_readonly=True, include_locator=False, include_submit=False
        )
        manifest_tool = get_read_project_manifest_schema()
        submit_tool = _submit_rule_overlay_schema()
        tools_all = (*det_tools, manifest_tool, submit_tool)
        tools_terminal_only = (submit_tool,)

        entrypoint_hint = (
            "Custom `entrypoints` merging is enabled: anchor non-standard framework "
            "entrypoints (e.g., MCP/FastMCP handlers or custom CLI dispatchers) in "
            "`entrypoints` when observed in authorized files.\n\n"
            if self.include_entrypoints
            else ""
        )
        manifest_list_text = ", ".join(manifest_files[:40]) if manifest_files else "(none)"
        initial_messages = [
            {
                "role": "user",
                "content": (
                    f"{playbook_text.strip()}\n\n"
                    f"{entrypoint_hint}"
                    f"## Target Metadata\n"
                    f"- language: `{language}`\n"
                    f"- checker_ids: `{json.dumps(checker_ids, ensure_ascii=False)}`\n"
                    f"- authorized_source_file_count: {len(staging.model_accessible_files)}\n"
                    f"- allowlisted_manifests: {manifest_list_text}\n"
                    f"- max_steps: {self.max_steps}\n"
                    f"- max_readonly_calls_per_turn: {self.max_readonly_calls_per_turn}\n\n"
                    f"## Existing Base Rule Coverage (do not duplicate)\n"
                    f"```json\n{json.dumps(base_summary, ensure_ascii=False, indent=2)}\n```\n\n"
                    "Start by listing files and reading relevant manifests, then inspect "
                    "framework wrappers and HTTP/subprocess/filesystem helpers with "
                    "`search_code` and `read_file_lines`. Call `submit_rule_overlay` once ready."
                ),
            }
        ]

        # 3. Check optional RULE_RECON cache and ALWAYS re-verify anchors on hit
        cache_key, primary_model = self._build_cache_key(
            language=language,
            checker_ids=checker_ids,
            repo_fingerprint=staging.repo_fingerprint,
            base_rule_bundle_hash=base_hash,
            playbook_hash=playbook_hash,
            manifest_files=manifest_files,
            initial_messages=initial_messages,
            tools_all=tools_all,
        )
        if cache_key is not None and primary_model is not None:
            cached = self.gateway.cache.get(
                cache_key, RuleOverlay, primary_model, stage="RULE_RECON"
            )
            if cached is not None:
                ver_res = self.verifier.verify(
                    cached.data,
                    root_dir=staging.staging_dir,
                    allowed_files=staging.model_accessible_files,
                )
                if ver_res.passed:
                    return ReconOutcome(
                        status="EMPTY" if cached.data.is_empty() else "CACHE_HIT",
                        overlay=cached.data,
                        cache_hit=True,
                        elapsed_ms=_elapsed(),
                        model_used=cached.data.model_used or cached.model_used,
                    )
                self.gateway.cache.exclude("RULE_RECON")
                return ReconOutcome(
                    status="FALLBACK_BASE",
                    overlay=None,
                    fallback_reason="CACHE_REVERIFY_FAILED",
                    cache_hit=False,
                    elapsed_ms=_elapsed(),
                    model_used=cached.model_used,
                )

        # 4. Run bounded multi-step loop (outside diagnostics session scope)
        dispatcher = ToolDispatcher(
            sandbox, redact_text=self.gateway.redact_text, deduplicate=False
        )
        loop_cfg = AgentLoopConfig(
            tier="strong",
            max_steps=self.max_steps,
            max_output_tokens=self.max_output_tokens,
            readonly_tool_names=_BASE_RECON_READONLY_TOOLS,
            terminal_tool_name="submit_rule_overlay",
            terminal_schema=RuleOverlaySubmission,
            tools_all=tools_all,
            tools_terminal_only=tools_terminal_only,
            temperature=0.0,
            final_step_tool_choice={
                "type": "function",
                "function": {"name": "submit_rule_overlay"},
            },
            final_step_prompt_hint=(
                "This is the final step. Call `submit_rule_overlay` now with only "
                "source-anchored rules observed during inspection (or empty lists if none "
                "are needed). Omit L0001: prefixes in anchor_symbol_or_quote."
            ),
            non_tool_prompt_hint=(
                "Invoke an authorized read-only tool (`list_repo_files`, "
                "`read_project_manifest`, `search_code`, `read_file_lines`, "
                "`read_symbol_definition`, `find_references`) or call `submit_rule_overlay`."
            ),
            max_verifier_repairs=1,
            max_readonly_calls_per_turn=self.max_readonly_calls_per_turn,
        )
        loop = BoundedAgentLoop(self.gateway, loop_cfg)

        def _handle_readonly(
            step_index: int,
            call_id: str,
            tool_name: str,
            tool_args: dict[str, Any],
        ) -> AgentToolObservation:
            if tool_name == "read_project_manifest":
                t_start = time.monotonic_ns()
                res = manifest_reader.read_manifest(
                    tool_args.get("file_path"),
                    redact_text=self.gateway.redact_text,
                )
                elapsed_ms = (time.monotonic_ns() - t_start) // 1_000_000
                return AgentToolObservation(
                    observation_json=res.observation_json,
                    trace_step=AgentTraceStep(
                        step_index=step_index,
                        tool_name="read_project_manifest",
                        target_path=res.target_path,
                        ok=res.ok,
                        status_code=res.status_code,
                        item_count=1 if res.ok else 0,
                        truncated=res.truncated,
                        elapsed_ms=elapsed_ms,
                    ),
                )

            outcome = dispatcher.execute_readonly(
                step_index=step_index,
                tool_call_id=call_id,
                tool_name=tool_name,
                arguments=tool_args,
                trust_domain=loop.active_trust_domain,
            )
            st = outcome.trace_step
            return AgentToolObservation(
                observation_json=outcome.observation_json,
                trace_step=AgentTraceStep(
                    step_index=st.step_index,
                    tool_name=st.tool_name,
                    target_path=st.target_path,
                    line_range=st.line_range,
                    symbol=st.symbol,
                    ok=st.ok,
                    status_code=st.status_code,
                    item_count=st.item_count,
                    truncated=st.truncated,
                    duplicate_suppressed=st.duplicate_suppressed,
                    elapsed_ms=st.elapsed_ms,
                    reasons=outcome.reasons,
                ),
            )

        def _verify_hook(candidate: RuleOverlaySubmission) -> VerifierResult[RuleOverlay]:
            try:
                overlay = self._build_overlay(
                    candidate,
                    language=language,
                    checker_ids=checker_ids,
                    repo_fingerprint=staging.repo_fingerprint,
                    base_rule_bundle_hash=base_hash,
                    model_used=None,
                )
            except RedactionError:
                raise
            except (ValidationError, ValueError) as exc:
                return VerifierResult(
                    passed=False,
                    data=None,
                    failures=(redact_log_text(str(exc))[:300],),
                    item_count=0,
                    failure_status_code="OVERLAY_SCHEMA_FAILED",
                    repair_instruction=(
                        "Fix the rule overlay schema/size violations and resubmit "
                        "`submit_rule_overlay`."
                    ),
                )

            ver_res = self.verifier.verify(
                overlay,
                root_dir=staging.staging_dir,
                allowed_files=staging.model_accessible_files,
            )
            if not ver_res.passed:
                return VerifierResult(
                    passed=False,
                    data=overlay,
                    failures=ver_res.failures,
                    item_count=ver_res.checked_count,
                    failure_status_code="ANCHOR_VERIFICATION_FAILED",
                    repair_instruction=(
                        "Fix or remove every rule whose anchor_file/anchor_line/"
                        "anchor_symbol_or_quote failed verification against authorized source "
                        "files (omit L0001: prefixes), then resubmit `submit_rule_overlay`."
                    ),
                )
            return VerifierResult(
                passed=True,
                data=overlay,
                failures=(),
                item_count=ver_res.checked_count,
            )

        # RedactionError is NEVER caught here — propagates Fail-Closed immediately!
        loop_out = loop.run(
            initial_messages=initial_messages,
            readonly_handler=_handle_readonly,
            verifier_hook=_verify_hook,
        )

        if loop_out.terminated_reason == "SUBMITTED" and loop_out.payload is not None:
            try:
                final_overlay = self._build_overlay(
                    loop_out.payload,
                    language=language,
                    checker_ids=checker_ids,
                    repo_fingerprint=staging.repo_fingerprint,
                    base_rule_bundle_hash=base_hash,
                    model_used=loop_out.model_used,
                )
                raw_json = json.dumps(
                    final_overlay.model_dump(mode="json"),
                    ensure_ascii=False,
                    sort_keys=True,
                )
                clean_json = self.gateway.redact_json_text(raw_json)
                if len(clean_json.encode("utf-8")) > MAX_OVERLAY_BYTES:
                    raise ValueError(f"rule_overlay exceeds {MAX_OVERLAY_BYTES} bytes")
                if contains_unredacted_credential(clean_json):
                    raise RedactionError("Unredacted credential detected in rule overlay")
                final_overlay = RuleOverlay.model_validate_json(clean_json, strict=True)
            except RedactionError:
                raise
            except (ValidationError, ValueError) as exc:
                self.gateway.cache.exclude("RULE_RECON")
                return ReconOutcome(
                    status="FALLBACK_BASE",
                    overlay=None,
                    fallback_reason=redact_log_text(f"OVERLAY_INVALID: {exc}")[:240],
                    elapsed_ms=_elapsed(),
                    attempted_turns=loop_out.attempted_turns,
                    model_used=loop_out.model_used,
                    verifier_rejected_once=loop_out.verifier_rejected_once,
                    trace=tuple(loop_out.trace),
                )

            if (
                cache_key is not None
                and not loop_out.mixed_model
                and loop_out.pinned_endpoint_index == 0
            ):
                try:
                    self.gateway.cache.store_validated(
                        cache_key,
                        final_overlay.model_dump_json(),
                        loop_out.usage,
                        stage="RULE_RECON",
                    )
                except ValidationError as error:
                    self.gateway.cache.invalid_write("RULE_RECON", error)
            else:
                self.gateway.cache.exclude("RULE_RECON")

            return ReconOutcome(
                status="EMPTY" if final_overlay.is_empty() else "APPLIED",
                overlay=final_overlay,
                cache_hit=False,
                elapsed_ms=_elapsed(),
                attempted_turns=loop_out.attempted_turns,
                model_used=final_overlay.model_used,
                verifier_rejected_once=loop_out.verifier_rejected_once,
                trace=tuple(loop_out.trace),
            )

        self.gateway.cache.exclude("RULE_RECON")
        raw_reason = loop_out.terminated_reason
        if loop_out.error_reason and loop_out.terminated_reason == "GATEWAY_ERROR":
            raw_reason = f"GATEWAY_ERROR: {loop_out.error_reason}"
        return ReconOutcome(
            status="FALLBACK_BASE",
            overlay=None,
            fallback_reason=self.gateway.redact_text(raw_reason)[:240],
            budget_tripped=(loop_out.terminated_reason == "BUDGET_EXCEEDED"),
            elapsed_ms=_elapsed(),
            attempted_turns=loop_out.attempted_turns,
            model_used=loop_out.model_used,
            verifier_rejected_once=loop_out.verifier_rejected_once,
            trace=tuple(loop_out.trace),
        )
