"""Stage 2 MAP agent extending Stage 0 RECON for --audit-profile agent.

Produces repo_archetype, entry_surfaces (<=50), trust_boundaries (<=20), and an
optional source-anchored rule_overlay_v1 delta while reusing BoundedAgentLoop,
ProjectManifestReader, ToolDispatcher, and RuleOverlayVerifier.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..agent import (
    AGENT_LOOP_VERSION,
    AgentLoopConfig,
    AgentToolObservation,
    AgentTraceStep,
    BoundedAgentLoop,
    VerifierResult,
)
from ..artifacts import RuleBundle
from ..caseboard.schemas import (
    MAX_ENTRY_SURFACES,
    MAX_TRUST_BOUNDARIES,
    Archetype,
    EntrySurface,
    TrustBoundary,
)
from ..gateway import CacheContext, TieredModelGateway
from ..gateway.budget import Usage
from ..models import combined_sha256, json_sha256
from ..runner.staging import ACCESS_POLICY_VERSION, StagingView
from ..security import (
    REDACTION_POLICY_VERSION,
    RedactionError,
    contains_unredacted_credential,
    redact_log_text,
)
from ..tools import TOOL_IMPL_VERSION, StagingFileSandbox, ToolDispatcher, get_openai_tool_schemas
from .agent import _BASE_RECON_READONLY_TOOLS, _summarize_base_rules
from .manifest import (
    ProjectManifestReader,
    discover_manifest_files,
    get_read_project_manifest_schema,
)
from .schemas import (
    MAX_OVERLAY_BYTES,
    MAX_OVERLAY_ENTRYPOINTS,
    MAX_OVERLAY_SANITIZERS,
    MAX_OVERLAY_SINKS,
    MAX_OVERLAY_SOURCES,
    MAX_OVERLAY_TOTAL_RULES,
    RULE_OVERLAY_SCHEMA_VERSION,
    OverlayEntrypointRule,
    OverlayLanguage,
    OverlaySanitizerRule,
    OverlaySinkRule,
    OverlaySourceRule,
    RuleOverlay,
    RuleOverlayStatus,
    RuleOverlaySubmission,
)
from .verifier import RuleOverlayVerifier

MAP_CACHE_VERSION = "map_v1"


class MapSubmission(BaseModel):
    """Terminal payload for Stage 2 MAP (architecture profile + optional rule overlay)."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    repo_archetype: Archetype = "mixed"
    entry_surfaces: list[EntrySurface] = Field(default_factory=list, max_length=MAX_ENTRY_SURFACES)
    trust_boundaries: list[TrustBoundary] = Field(
        default_factory=list, max_length=MAX_TRUST_BOUNDARIES
    )
    sources: list[OverlaySourceRule] = Field(default_factory=list, max_length=MAX_OVERLAY_SOURCES)
    sinks: list[OverlaySinkRule] = Field(default_factory=list, max_length=MAX_OVERLAY_SINKS)
    sanitizers: list[OverlaySanitizerRule] = Field(
        default_factory=list, max_length=MAX_OVERLAY_SANITIZERS
    )
    entrypoints: list[OverlayEntrypointRule] = Field(
        default_factory=list, max_length=MAX_OVERLAY_ENTRYPOINTS
    )

    def to_overlay_submission(self) -> RuleOverlaySubmission:
        return RuleOverlaySubmission(
            sources=self.sources,
            sinks=self.sinks,
            sanitizers=self.sanitizers,
            entrypoints=self.entrypoints,
        )


class CachedMapPayload(BaseModel):
    """Cached MAP output re-verified on replay."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    repo_archetype: Archetype
    entry_surfaces: list[EntrySurface] = Field(default_factory=list, max_length=MAX_ENTRY_SURFACES)
    trust_boundaries: list[TrustBoundary] = Field(
        default_factory=list, max_length=MAX_TRUST_BOUNDARIES
    )
    overlay: RuleOverlay | None = None
    model_used: str | None = None


@dataclass(frozen=True, slots=True)
class MapOutcome:
    """Result of Stage 2 MAP; defaults safely to mixed archetype + FALLBACK_BASE."""

    repo_archetype: Archetype
    entry_surfaces: tuple[EntrySurface, ...]
    trust_boundaries: tuple[TrustBoundary, ...]
    overlay_status: RuleOverlayStatus
    overlay: RuleOverlay | None
    tier_used: Literal["fast", "strong"]
    fallback_reason: str | None = None
    cache_hit: bool = False
    budget_tripped: bool = False
    elapsed_ms: int = 0
    attempted_turns: int = 0
    model_used: str | None = None
    usage: Usage = Usage(0, 0, 0, False)
    trace: tuple[AgentTraceStep, ...] = ()


def _submit_map_schema() -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": "submit_map_profile",
            "description": (
                "Submit the repository MAP profile (repo_archetype, entry_surfaces<=50, "
                "trust_boundaries<=20) and optional source-anchored rule_overlay_v1 delta "
                f"(total rules<={MAX_OVERLAY_TOTAL_RULES})."
            ),
            "parameters": MapSubmission.model_json_schema(),
        },
    }


_ZERO_USAGE = Usage(0, 0, 0, False)


def _fallback_outcome(
    *,
    tier: Literal["fast", "strong"],
    reason: str,
    elapsed_ms: int,
    budget_tripped: bool = False,
    attempted_turns: int = 0,
    model_used: str | None = None,
    usage: Usage = _ZERO_USAGE,
    trace: tuple[AgentTraceStep, ...] = (),
) -> MapOutcome:
    return MapOutcome(
        repo_archetype="mixed",
        entry_surfaces=(),
        trust_boundaries=(),
        overlay_status="FALLBACK_BASE",
        overlay=None,
        tier_used=tier,
        fallback_reason=redact_log_text(reason)[:240],
        budget_tripped=budget_tripped,
        elapsed_ms=elapsed_ms,
        attempted_turns=attempted_turns,
        model_used=model_used,
        usage=usage,
        trace=trace,
    )


class BoundedMapAgent:
    """Bounded read-only Stage 2 MAP agent with configurable fast|strong model tier."""

    def __init__(
        self,
        gateway: TieredModelGateway,
        *,
        tier: Literal["fast", "strong"] = "strong",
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
        self.tier: Literal["fast", "strong"] = tier
        self.verifier = verifier or RuleOverlayVerifier(line_tolerance=2)
        self.max_steps = max_steps
        self.max_readonly_calls_per_turn = max_readonly_calls_per_turn
        self.max_output_tokens = max_output_tokens
        self.include_entrypoints = include_entrypoints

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
        routes = self.gateway.routes_for_tier(self.tier)
        if not routes:
            return None, None
        primary = routes[0]
        ep_identity = self.gateway.endpoint_identity(primary)
        model_label = self.gateway.redact_text(primary.model)
        cache_ctx = CacheContext(
            repo_fingerprint=repo_fingerprint,
            rule_bundle_hash=base_rule_bundle_hash,
            finding_id=MAP_CACHE_VERSION,
            stage="RULE_RECON",
            playbook_hash=playbook_hash,
            schema_version=MAP_CACHE_VERSION,
        )
        hash_parts: list[Any] = [
            MAP_CACHE_VERSION,
            self.tier,
            ep_identity,
            AGENT_LOOP_VERSION,
            TOOL_IMPL_VERSION,
            ACCESS_POLICY_VERSION,
            REDACTION_POLICY_VERSION,
            language,
            list(dict.fromkeys(checker_ids)),
            json_sha256(list(manifest_files)),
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

    def _verify_map_anchors(
        self,
        submission: MapSubmission | CachedMapPayload,
        *,
        staging: StagingView,
    ) -> tuple[bool, tuple[str, ...]]:
        allowed = staging.model_accessible_files
        failures: list[str] = []
        for idx, es in enumerate(submission.entry_surfaces):
            if es.file_path not in allowed:
                failures.append(f"entry_surfaces[{idx}]: file not accessible: {es.file_path}")
        for idx, tb in enumerate(submission.trust_boundaries):
            if tb.evidence_anchor is not None and tb.evidence_anchor.file_path not in allowed:
                failures.append(
                    f"trust_boundaries[{idx}]: anchor file not accessible: "
                    f"{tb.evidence_anchor.file_path}"
                )
        return (not failures), tuple(failures)

    def _build_overlay(
        self,
        submission: MapSubmission,
        *,
        language: OverlayLanguage,
        checker_ids: Sequence[str],
        repo_fingerprint: str,
        base_rule_bundle_hash: str,
        model_used: str | None,
    ) -> RuleOverlay | None:
        if (
            not submission.sources
            and not submission.sinks
            and not submission.sanitizers
            and not submission.entrypoints
        ):
            return None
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

    def run(
        self,
        *,
        staging: StagingView,
        sandbox: StagingFileSandbox,
        base_bundle: RuleBundle,
        language: OverlayLanguage,
        playbook_text: str,
        playbook_hash: str,
    ) -> MapOutcome:
        """Execute Stage 2 MAP; RedactionError always propagates Fail-Closed."""
        started = time.monotonic_ns()

        def _elapsed() -> int:
            return (time.monotonic_ns() - started) // 1_000_000

        if not self.gateway.routes_for_tier(self.tier):
            return _fallback_outcome(
                tier=self.tier,
                reason=f"NO_{self.tier.upper()}_ENDPOINT",
                elapsed_ms=_elapsed(),
            )

        base_summary = _summarize_base_rules(base_bundle)
        checker_ids = base_summary["checker_ids"] or [
            "taint_flow_python_input" if language == "python" else "taint_flow_js_input"
        ]
        base_hash = base_bundle.manifest.rule_bundle_hash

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
        submit_tool = _submit_map_schema()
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
                    "## Stage 2 MAP Extension\n"
                    "In addition to optional rule overlay deltas, classify `repo_archetype` "
                    "(`web_api`, `cli_local`, `library_protocol`, `agent_mcp`, `mixed`), "
                    "enumerate `entry_surfaces` (<=50), and document `trust_boundaries` (<=20).\n"
                    "Keep descriptions, `auth_note`, `name`, and `rationale` concise so the "
                    "structured JSON fits cleanly within output token limits.\n\n"
                    f"{entrypoint_hint}"
                    f"## Target Metadata\n"
                    f"- language: `{language}`\n"
                    f"- map_model_tier: `{self.tier}`\n"
                    f"- checker_ids: `{json.dumps(checker_ids, ensure_ascii=False)}`\n"
                    f"- authorized_source_file_count: {len(staging.model_accessible_files)}\n"
                    f"- allowlisted_manifests: {manifest_list_text}\n"
                    f"- max_steps: {self.max_steps}\n\n"
                    f"## Existing Base Rule Coverage (do not duplicate)\n"
                    f"```json\n{json.dumps(base_summary, ensure_ascii=False, indent=2)}\n```\n\n"
                    "Call `submit_map_profile` once ready."
                ),
            }
        ]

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
                cache_key, CachedMapPayload, primary_model, stage="RULE_RECON"
            )
            if cached is not None:
                ok_map, _ = self._verify_map_anchors(cached.data, staging=staging)
                ok_overlay = True
                if cached.data.overlay is not None:
                    ov_ver = self.verifier.verify(
                        cached.data.overlay,
                        root_dir=staging.staging_dir,
                        allowed_files=staging.model_accessible_files,
                    )
                    ok_overlay = ov_ver.passed
                if ok_map and ok_overlay:
                    ov_status: RuleOverlayStatus = (
                        "EMPTY" if cached.data.overlay is None else "CACHE_HIT"
                    )
                    return MapOutcome(
                        repo_archetype=cached.data.repo_archetype,
                        entry_surfaces=tuple(cached.data.entry_surfaces),
                        trust_boundaries=tuple(cached.data.trust_boundaries),
                        overlay_status=ov_status,
                        overlay=cached.data.overlay,
                        tier_used=self.tier,
                        cache_hit=True,
                        elapsed_ms=_elapsed(),
                        model_used=cached.data.model_used or cached.model_used,
                    )
                self.gateway.cache.exclude("RULE_RECON")
                return _fallback_outcome(
                    tier=self.tier,
                    reason="CACHE_REVERIFY_FAILED",
                    elapsed_ms=_elapsed(),
                    model_used=cached.model_used,
                )

        dispatcher = ToolDispatcher(
            sandbox,
            redact_text=self.gateway.redact_text,
            redact_file_text=lambda s, fp: self.gateway.redact_text(s, file_path=fp),
            deduplicate=False,
        )
        loop_cfg = AgentLoopConfig(
            tier=self.tier,
            max_steps=self.max_steps,
            max_output_tokens=self.max_output_tokens,
            readonly_tool_names=_BASE_RECON_READONLY_TOOLS,
            terminal_tool_name="submit_map_profile",
            terminal_schema=MapSubmission,
            tools_all=tools_all,
            tools_terminal_only=tools_terminal_only,
            temperature=0.0,
            final_step_tool_choice={
                "type": "function",
                "function": {"name": "submit_map_profile"},
            },
            final_step_prompt_hint=(
                "This is the final step. Call `submit_map_profile` now with observed "
                "repo_archetype, entry_surfaces, trust_boundaries, and any source-anchored rules."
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
                        elapsed_ms=(time.monotonic_ns() - t_start) // 1_000_000,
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

        def _verify_hook(candidate: MapSubmission) -> VerifierResult[RuleOverlay | None]:
            ok_map, map_failures = self._verify_map_anchors(candidate, staging=staging)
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
                    failures=(*map_failures, redact_log_text(str(exc))[:300]),
                    item_count=0,
                    failure_status_code="MAP_SCHEMA_FAILED",
                )

            all_failures = list(map_failures)
            checked = len(candidate.entry_surfaces) + len(candidate.trust_boundaries)
            if overlay is not None:
                ov_ver = self.verifier.verify(
                    overlay,
                    root_dir=staging.staging_dir,
                    allowed_files=staging.model_accessible_files,
                )
                checked += ov_ver.checked_count
                if not ov_ver.passed:
                    all_failures.extend(ov_ver.failures)
            if all_failures:
                return VerifierResult(
                    passed=False,
                    data=overlay,
                    failures=tuple(all_failures),
                    item_count=checked,
                    failure_status_code="ANCHOR_VERIFICATION_FAILED",
                )
            return VerifierResult(passed=True, data=overlay, failures=(), item_count=checked)

        loop_out = loop.run(
            initial_messages=initial_messages,
            readonly_handler=_handle_readonly,
            verifier_hook=_verify_hook,
        )

        if loop_out.terminated_reason == "SUBMITTED" and loop_out.payload is not None:
            payload = loop_out.payload
            try:
                overlay = self._build_overlay(
                    payload,
                    language=language,
                    checker_ids=checker_ids,
                    repo_fingerprint=staging.repo_fingerprint,
                    base_rule_bundle_hash=base_hash,
                    model_used=loop_out.model_used,
                )
                if overlay is not None:
                    raw_ov = json.dumps(
                        overlay.model_dump(mode="json"), ensure_ascii=False, sort_keys=True
                    )
                    clean_ov = self.gateway.redact_json_text(raw_ov)
                    if len(clean_ov.encode("utf-8")) > MAX_OVERLAY_BYTES:
                        raise ValueError(f"rule_overlay exceeds {MAX_OVERLAY_BYTES} bytes")
                    if contains_unredacted_credential(clean_ov):
                        raise RedactionError("Unredacted credential detected in rule overlay")
                    overlay = RuleOverlay.model_validate_json(clean_ov, strict=True)

                cached_obj = CachedMapPayload(
                    repo_archetype=payload.repo_archetype,
                    entry_surfaces=payload.entry_surfaces,
                    trust_boundaries=payload.trust_boundaries,
                    overlay=overlay,
                    model_used=loop_out.model_used,
                )
                raw_map = json.dumps(
                    cached_obj.model_dump(mode="json"), ensure_ascii=False, sort_keys=True
                )
                clean_map = self.gateway.redact_json_text(raw_map)
                if contains_unredacted_credential(clean_map):
                    raise RedactionError("Unredacted credential detected in map profile")
                cached_obj = CachedMapPayload.model_validate_json(clean_map, strict=True)
            except RedactionError:
                raise
            except (ValidationError, ValueError) as exc:
                self.gateway.cache.exclude("RULE_RECON")
                return _fallback_outcome(
                    tier=self.tier,
                    reason=f"MAP_INVALID: {exc}",
                    elapsed_ms=_elapsed(),
                    attempted_turns=loop_out.attempted_turns,
                    model_used=loop_out.model_used,
                    usage=loop_out.usage,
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
                        cached_obj.model_dump_json(),
                        loop_out.usage,
                        stage="RULE_RECON",
                    )
                except ValidationError as error:
                    self.gateway.cache.invalid_write("RULE_RECON", error)
            else:
                self.gateway.cache.exclude("RULE_RECON")

            return MapOutcome(
                repo_archetype=cached_obj.repo_archetype,
                entry_surfaces=tuple(cached_obj.entry_surfaces),
                trust_boundaries=tuple(cached_obj.trust_boundaries),
                overlay_status="EMPTY" if cached_obj.overlay is None else "APPLIED",
                overlay=cached_obj.overlay,
                tier_used=self.tier,
                cache_hit=False,
                elapsed_ms=_elapsed(),
                attempted_turns=loop_out.attempted_turns,
                model_used=cached_obj.model_used,
                usage=loop_out.usage,
                trace=tuple(loop_out.trace),
            )

        self.gateway.cache.exclude("RULE_RECON")
        reason = loop_out.terminated_reason
        if loop_out.error_reason and loop_out.terminated_reason == "GATEWAY_ERROR":
            reason = f"GATEWAY_ERROR: {loop_out.error_reason}"
        return _fallback_outcome(
            tier=self.tier,
            reason=reason,
            elapsed_ms=_elapsed(),
            budget_tripped=(loop_out.terminated_reason == "BUDGET_EXCEEDED"),
            attempted_turns=loop_out.attempted_turns,
            model_used=loop_out.model_used,
            usage=loop_out.usage,
            trace=tuple(loop_out.trace),
        )
