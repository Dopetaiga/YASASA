"""Immutable deterministic audit state machine for single-repo static audits."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from .. import __version__
from ..artifacts import (
    DEFAULT_PLAYBOOK_RELATIVE_PATHS,
    ArtifactValidationError,
    RuleBundle,
    default_rule_path_for_language,
    load_playbooks,
    load_rule_bundle,
)
from ..caseboard.schemas import CaseboardReport
from ..caseboard.store import CaseboardStore
from ..config import Settings
from ..gateway import (
    BudgetExceededError,
    CacheContext,
    ModelGatewayError,
    SchemaValidationFailedError,
    TieredModelGateway,
    compute_finding_rule_hash,
)
from ..gateway.budget import Usage
from ..languages import resolve_language_profile
from ..models import (
    AuditReport,
    AuditVerdict,
    ContextSlice,
    EvidenceCitation,
    NormalizedFinding,
    RuleManifest,
    RunStatus,
    RunTelemetry,
    ScanDiagnostics,
    SliceSummary,
    TraceHop,
    json_sha256,
)
from ..recon.agent import BoundedRepoReconAgent, load_recon_playbook
from ..recon.map_agent import BoundedMapAgent
from ..recon.merge import merge_rule_overlay
from ..recon.schemas import (
    RULE_OVERLAY_FILENAME,
    RuleOverlaySummary,
    serialize_rule_overlay,
)
from ..runner import (
    ACCESS_POLICY_VERSION,
    CommandBuilder,
    StagingView,
    YasaPythonRunner,
    create_staging_view,
    redact_log_text,
    run_sharded_scan,
    scan_deterministic_sink_fallback,
    select_files_for_shards,
)
from ..slicer import AstContextSlicer
from ..tools import StagingFileSandbox
from ..tools.runtime_memory import DEFAULT_OPTIONS, Counter, RuntimeOptions, SnapshotMemory
from .agent_critic import BoundedCriticAgent
from .agent_orchestrator import run_agent_investigation_stages
from .schemas import CriticResponse, PreFilterResponse
from .scoped_budget import QuotaAllocation, ScopedBudgetView
from .signal_scorer import score_repository_signals
from .verifier import VERIFIER_VERSION, EvidenceVerifier, check_verdict_substance

SCHEMA_VERSION: Literal["1.2-draft", "1.2"] = "1.2"
EXCLUDED_SNIPPET_MARKER = "[EXCLUDED_BY_MODEL_ACCESS_POLICY]"


@dataclass(frozen=True, slots=True)
class VisibilityMetrics:
    """In-memory Change 10a observability counters (leaves runtime_diagnostics 1.0 untouched)."""

    staging_excluded_source_files: int = 0
    tool_empty_result_counts: dict[str, int] = field(default_factory=dict)
    redacted_lines_count: int = 0
    redacted_files_count: int = 0


def _mask_disallowed_hop_snippets(
    finding: NormalizedFinding,
    accessible_files: frozenset[str],
) -> NormalizedFinding:
    """Mask hop.snippet for any file outside model_accessible_files before prompts or reports."""
    masked_hops: list[TraceHop] = []
    changed = False
    for hop in finding.hops:
        if hop.file_path not in accessible_files and hop.snippet != EXCLUDED_SNIPPET_MARKER:
            masked_hops.append(hop.model_copy(update={"snippet": EXCLUDED_SNIPPET_MARKER}))
            changed = True
        else:
            masked_hops.append(hop)
    if not changed:
        return finding
    return finding.model_copy(update={"hops": masked_hops})


def _elapsed_ms(started: int) -> int:
    return (time.monotonic_ns() - started) // 1_000_000


def _build_finding_prompt(
    playbook_text: str,
    finding: NormalizedFinding,
    context_slice: ContextSlice,
) -> str:
    finding_meta = {
        "finding_id": finding.finding_id,
        "checker_id": finding.checker_id,
        "rule_name": finding.rule_name,
        "cwe_tag": finding.cwe_tag,
        "entrypoint_file": finding.entrypoint_file,
        "entrypoint_func": finding.entrypoint_func,
        "entrypoint_attr": finding.entrypoint_attr,
        "sink_file": finding.sink_file,
        "sink_line": finding.sink_line,
        "hops": [hop.model_dump() for hop in finding.hops],
    }
    slice_body = "\n\n".join(context_slice.snippet_blocks) or "(no source context available)"
    return (
        f"{playbook_text.strip()}\n\n"
        f"## Candidate Finding Metadata\n"
        f"```json\n{json.dumps(finding_meta, ensure_ascii=False, indent=2)}\n```\n\n"
        f"## ContextSlice (truncated={context_slice.truncated}, "
        f"fallback_mode={context_slice.fallback_mode})\n"
        f"{slice_body}\n"
    )


def _to_slice_summary(context_slice: ContextSlice) -> SliceSummary:
    return SliceSummary(
        finding_id=context_slice.finding_id,
        files_included=context_slice.files_included,
        char_count=context_slice.char_count,
        estimated_tokens=context_slice.estimated_tokens,
        truncated=context_slice.truncated,
        compression_ratio=context_slice.compression_ratio,
        fallback_mode=context_slice.fallback_mode,
        notes=context_slice.notes,
    )


class AuditPipeline:
    """Immutable deterministic state machine for single-repository defensive static audits."""

    def __init__(
        self,
        settings: Settings,
        *,
        runner: YasaPythonRunner | None = None,
        slicer: AstContextSlicer | None = None,
        gateway: TieredModelGateway | None = None,
        verifier: EvidenceVerifier | None = None,
        runtime_options: RuntimeOptions = DEFAULT_OPTIONS,
        read_counter: Counter | None = None,
    ) -> None:
        self.settings = settings
        self.runtime_options = runtime_options
        self.read_counter = read_counter
        self.runner = runner or YasaPythonRunner(settings)
        self.slicer = slicer or AstContextSlicer(
            max_chars=settings.slice_max_chars,
            max_func_lines=settings.slice_max_func_lines,
        )
        self._external_gateway = gateway
        self.verifier = verifier or EvidenceVerifier(line_tolerance=2)
        self.last_overlay_json: str | None = None
        self.last_overlay_summary: RuleOverlaySummary | None = None
        self.last_caseboard_report: CaseboardReport | None = None
        self.last_visibility_metrics = VisibilityMetrics()

    def _empty_telemetry(self, stage_timings: dict[str, int]) -> RunTelemetry:
        return RunTelemetry(
            stage_timings_ms=stage_timings,
            llm_calls_used=0,
            llm_calls_limit=self.settings.max_llm_calls,
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            hallucination_rejected_count=0,
            budget_tripped=False,
        )

    def _build_telemetry(
        self,
        gateway: TieredModelGateway | None,
        stage_timings: dict[str, int],
        *,
        hallucination_rejected_count: int = 0,
    ) -> RunTelemetry:
        if gateway is None:
            return self._empty_telemetry(stage_timings)
        gw_tel = gateway.telemetry_fields()
        return RunTelemetry(
            stage_timings_ms=stage_timings,
            llm_calls_used=int(gw_tel["llm_calls_used"]),  # type: ignore[arg-type]
            llm_calls_limit=int(gw_tel["llm_calls_limit"]),  # type: ignore[arg-type]
            tokens_by_tier=dict(gw_tel["tokens_by_tier"]),  # type: ignore[arg-type]
            usage_status=gw_tel["usage_status"],  # type: ignore[arg-type]
            cache_hits=int(gw_tel["cache_hits"]),  # type: ignore[arg-type]
            cache_misses=int(gw_tel["cache_misses"]),  # type: ignore[arg-type]
            hallucination_rejected_count=hallucination_rejected_count,
            budget_tripped=bool(gw_tel["budget_tripped"]),
        )

    def _config_error_report(
        self,
        *,
        run_id: str,
        created_at: datetime,
        target_name: str,
        warnings: list[str],
        stage_timings: dict[str, int],
        playbook_hashes: dict[str, str] | None = None,
        rule_manifest: RuleManifest | None = None,
        repo_fingerprint: str | None = None,
    ) -> AuditReport:
        diagnostics = ScanDiagnostics(
            run_status="CONFIG_ERROR",
            yasa_exit_code=None,
            yasa_version=None,
            excluded_dirs=list(self.settings.excluded_dirs),
            skipped_symlinks={},
            parse_failures={},
            files_scanned=None,
            entrypoints_count=None,
            sources_count=None,
            sinks_count=None,
            mem_limit_env_mb=self.settings.yasa_mem_limit_delta_mb,
            timeout_seconds=self.settings.yasa_timeout_seconds,
            timed_out=False,
            log_excerpt="",
            warnings=warnings,
        )
        return AuditReport(
            schema_version=SCHEMA_VERSION,
            audit_mode=self.settings.audit_mode,
            run_id=run_id,
            created_at=created_at,
            app_version=__version__,
            yasa_version=None,
            target_repo_name=target_name,
            repo_fingerprint=repo_fingerprint,
            config_fingerprint=self.settings.config_fingerprint(),
            rule_manifest=rule_manifest,
            playbook_hashes=playbook_hashes or {},
            run_status="CONFIG_ERROR",
            scan_diagnostics=diagnostics,
            findings=[],
            slices_summary=[],
            verdicts=[],
            telemetry=self._empty_telemetry(stage_timings),
        )

    def run(
        self,
        target_dir: Path,
        *,
        rule_paths: Sequence[str | Path] | None = None,
        playbook_paths: dict[str, str | Path] | None = None,
        base_dir: Path | None = None,
        include_subdirs: Sequence[str] | None = None,
        output_dir: Path | None = None,
        skip_prefilter: bool = False,
        offline: bool = False,
        shard_by_subdir: bool = False,
        command_builder: CommandBuilder | None = None,
        skip_binary_check: bool = False,
        yasa_version_override: str | None = None,
    ) -> AuditReport:
        """Execute INIT->SCAN->SLICE->PRE_FILTER->CRITIC->VERIFY_EVIDENCE->REPORT."""
        run_id = uuid.uuid4().hex[:16]
        created_at = datetime.now(UTC)
        resolved_target = target_dir.expanduser().resolve(strict=False)
        target_name = resolved_target.name or str(target_dir)
        stage_timings: dict[str, int] = {}
        self.last_overlay_json = None
        self.last_overlay_summary = RuleOverlaySummary(status="OFF")
        self.last_caseboard_report = None
        self.last_visibility_metrics = VisibilityMetrics()
        is_agent_profile = self.settings.audit_profile == "agent"

        # --- Stage 1: INIT ---
        t_init = time.monotonic_ns()
        profile, _lang_counts = resolve_language_profile(
            self.settings.language,
            resolved_target,
            excluded_dirs=self.settings.excluded_dirs,
            include_subdirs=include_subdirs,
        )
        effective_rules = (
            list(rule_paths) if rule_paths else [default_rule_path_for_language(profile.name)]
        )
        effective_playbooks = playbook_paths or DEFAULT_PLAYBOOK_RELATIVE_PATHS

        try:
            playbooks = load_playbooks(effective_playbooks, base_dir=base_dir)
        except ArtifactValidationError as exc:
            stage_timings["INIT"] = _elapsed_ms(t_init)
            return self._config_error_report(
                run_id=run_id,
                created_at=created_at,
                target_name=target_name,
                warnings=[str(exc)],
                stage_timings=stage_timings,
            )

        try:
            rule_bundle = load_rule_bundle(effective_rules, base_dir=base_dir)
        except ArtifactValidationError as exc:
            stage_timings["INIT"] = _elapsed_ms(t_init)
            return self._config_error_report(
                run_id=run_id,
                created_at=created_at,
                target_name=target_name,
                warnings=[str(exc)],
                stage_timings=stage_timings,
                playbook_hashes=playbooks.hashes,
            )

        # Validate cache_path outside target before creating staging
        try:
            resolved_cache_path = self.settings.cache_path_for(resolved_target)
        except ValueError as exc:
            stage_timings["INIT"] = _elapsed_ms(t_init)
            return self._config_error_report(
                run_id=run_id,
                created_at=created_at,
                target_name=target_name,
                warnings=[str(exc)],
                stage_timings=stage_timings,
                playbook_hashes=playbooks.hashes,
                rule_manifest=rule_bundle.manifest,
            )

        try:
            staging: StagingView = create_staging_view(
                resolved_target,
                excluded_dirs=self.settings.excluded_dirs,
                include_subdirs=include_subdirs,
                output_dir=output_dir,
                cache_path=resolved_cache_path,
                allowed_extensions=profile.source_extensions,
            )
        except ValueError as exc:
            stage_timings["INIT"] = _elapsed_ms(t_init)
            return self._config_error_report(
                run_id=run_id,
                created_at=created_at,
                target_name=target_name,
                warnings=[str(exc)],
                stage_timings=stage_timings,
                playbook_hashes=playbooks.hashes,
                rule_manifest=rule_bundle.manifest,
            )

        stage_timings["INIT"] = _elapsed_ms(t_init)

        memory = None
        if self.runtime_options != DEFAULT_OPTIONS:
            memory = SnapshotMemory(
                run_id,
                json_sha256(str(staging.staging_dir)),
                staging.repo_fingerprint,
                profile.name,
                self.runtime_options,
            )
        owns_gateway = False
        gateway = self._external_gateway
        overlay_temp_dir: Path | None = None
        effective_rule_bundle: RuleBundle = rule_bundle
        active_overlay_hash: str | None = None
        try:
            accessible_set = staging.model_accessible_files
            sandbox = StagingFileSandbox(
                staging.staging_dir, accessible_set, memory=memory, counter=self.read_counter
            )

            caseboard_store: CaseboardStore | None = None
            agent_quota: QuotaAllocation | None = None
            if is_agent_profile:
                agent_quota = QuotaAllocation.compute(
                    total_tokens=self.settings.max_total_tokens,
                    total_calls=self.settings.max_llm_calls,
                    enable_falsifier=self.settings.enable_falsifier,
                )
                caseboard_store = CaseboardStore(
                    run_id=run_id,
                    budget_profile=agent_quota.profile,
                    accessible_files=accessible_set,
                )

            # --- Stage 2 MAP (agent profile) OR optional Stage 0 RECON (default profile) ---
            if is_agent_profile and caseboard_store is not None and agent_quota is not None:
                t_map = time.monotonic_ns()
                if not offline:
                    if gateway is None:
                        gateway = TieredModelGateway(
                            self.settings, target=resolved_target, offline=offline
                        )
                        owns_gateway = True
                    caseboard_store._redact_text = gateway.redact_text
                    try:
                        recon_pb_text, recon_pb_hash = load_recon_playbook(base_dir=base_dir)
                    except ArtifactValidationError as exc:
                        fb_reason = redact_log_text(f"MAP_PLAYBOOK_ERROR: {exc}")[:240]
                        caseboard_store.set_map_profile(
                            archetype="mixed", fallback_reason=fb_reason
                        )
                        self.last_overlay_summary = RuleOverlaySummary(
                            status="FALLBACK_BASE",
                            language=profile.name,
                            fallback_reason=fb_reason,
                        )
                    else:
                        map_agent = BoundedMapAgent(
                            gateway,
                            tier=self.settings.map_model_tier,
                            max_steps=self.settings.recon_max_steps,
                            max_readonly_calls_per_turn=self.settings.max_readonly_calls_per_turn,
                            max_output_tokens=self.settings.max_output_tokens,
                            include_entrypoints=self.settings.rule_overlay_include_entrypoints,
                        )
                        map_budget = ScopedBudgetView(
                            gateway.budget,
                            name="MAP",
                            max_tokens=agent_quota.map_quota.max_tokens,
                            max_calls=agent_quota.map_quota.max_calls,
                        )
                        with map_budget.bind_gateway(gateway):
                            map_outcome = map_agent.run(
                                staging=staging,
                                sandbox=sandbox,
                                base_bundle=rule_bundle,
                                language=profile.name,
                                playbook_text=recon_pb_text,
                                playbook_hash=recon_pb_hash,
                            )
                        caseboard_store.set_map_profile(
                            archetype=map_outcome.repo_archetype,
                            entry_surfaces=map_outcome.entry_surfaces,
                            trust_boundaries=map_outcome.trust_boundaries,
                            fallback_reason=map_outcome.fallback_reason,
                        )
                        if (
                            map_outcome.overlay_status in {"APPLIED", "CACHE_HIT"}
                            and map_outcome.overlay is not None
                            and not map_outcome.overlay.is_empty()
                        ):
                            serialized_overlay = serialize_rule_overlay(map_outcome.overlay)
                            overlay_temp_dir = Path(tempfile.mkdtemp(prefix="yasa_overlay_"))
                            (overlay_temp_dir / RULE_OVERLAY_FILENAME).write_text(
                                serialized_overlay, encoding="utf-8"
                            )
                            merge_result = merge_rule_overlay(
                                rule_bundle,
                                map_outcome.overlay,
                                include_entrypoints=self.settings.rule_overlay_include_entrypoints,
                            )
                            effective_rule_bundle = merge_result.bundle
                            active_overlay_hash = merge_result.overlay_hash
                            self.last_overlay_json = serialized_overlay
                            self.last_overlay_summary = RuleOverlaySummary(
                                status=map_outcome.overlay_status,
                                language=map_outcome.overlay.language,
                                sources_count=len(map_outcome.overlay.sources),
                                sinks_count=len(map_outcome.overlay.sinks),
                                sanitizers_count=len(map_outcome.overlay.sanitizers),
                                entrypoints_count=len(map_outcome.overlay.entrypoints),
                                skipped_entrypoints_count=len(merge_result.skipped_entrypoints),
                                cache_hit=map_outcome.cache_hit,
                                overlay_hash=merge_result.overlay_hash,
                                effective_rule_bundle_hash=merge_result.effective_rule_bundle_hash,
                                model_used=map_outcome.model_used,
                            )
                        else:
                            self.last_overlay_summary = RuleOverlaySummary(
                                status=map_outcome.overlay_status,
                                language=profile.name,
                                cache_hit=map_outcome.cache_hit,
                                fallback_reason=map_outcome.fallback_reason,
                                model_used=map_outcome.model_used,
                            )
                else:
                    caseboard_store.set_map_profile(
                        archetype="mixed", fallback_reason="OFFLINE_MODE"
                    )
                stage_timings["MAP"] = _elapsed_ms(t_map)
            elif self.settings.rule_overlay_mode == "auto" and not offline:
                t_recon = time.monotonic_ns()
                if gateway is None:
                    gateway = TieredModelGateway(
                        self.settings, target=resolved_target, offline=offline
                    )
                    owns_gateway = True
                try:
                    recon_pb_text, recon_pb_hash = load_recon_playbook(base_dir=base_dir)
                except ArtifactValidationError as exc:
                    self.last_overlay_summary = RuleOverlaySummary(
                        status="FALLBACK_BASE",
                        language=profile.name,
                        fallback_reason=redact_log_text(f"RECON_PLAYBOOK_ERROR: {exc}")[:240],
                    )
                else:
                    recon_agent = BoundedRepoReconAgent(
                        gateway,
                        max_steps=self.settings.recon_max_steps,
                        max_readonly_calls_per_turn=self.settings.max_readonly_calls_per_turn,
                        max_output_tokens=self.settings.max_output_tokens,
                        include_entrypoints=self.settings.rule_overlay_include_entrypoints,
                    )
                    recon_outcome = recon_agent.run(
                        staging=staging,
                        sandbox=sandbox,
                        base_bundle=rule_bundle,
                        language=profile.name,
                        playbook_text=recon_pb_text,
                        playbook_hash=recon_pb_hash,
                    )
                    if (
                        recon_outcome.status in {"APPLIED", "CACHE_HIT"}
                        and recon_outcome.overlay is not None
                        and not recon_outcome.overlay.is_empty()
                    ):
                        serialized_overlay = serialize_rule_overlay(recon_outcome.overlay)
                        overlay_temp_dir = Path(tempfile.mkdtemp(prefix="yasa_overlay_"))
                        (overlay_temp_dir / RULE_OVERLAY_FILENAME).write_text(
                            serialized_overlay, encoding="utf-8"
                        )
                        merge_result = merge_rule_overlay(
                            rule_bundle,
                            recon_outcome.overlay,
                            include_entrypoints=self.settings.rule_overlay_include_entrypoints,
                        )
                        effective_rule_bundle = merge_result.bundle
                        active_overlay_hash = merge_result.overlay_hash
                        self.last_overlay_json = serialized_overlay
                        self.last_overlay_summary = RuleOverlaySummary(
                            status=recon_outcome.status,
                            language=recon_outcome.overlay.language,
                            sources_count=len(recon_outcome.overlay.sources),
                            sinks_count=len(recon_outcome.overlay.sinks),
                            sanitizers_count=len(recon_outcome.overlay.sanitizers),
                            entrypoints_count=len(recon_outcome.overlay.entrypoints),
                            skipped_entrypoints_count=len(merge_result.skipped_entrypoints),
                            cache_hit=recon_outcome.cache_hit,
                            overlay_hash=merge_result.overlay_hash,
                            effective_rule_bundle_hash=merge_result.effective_rule_bundle_hash,
                            model_used=recon_outcome.model_used,
                        )
                    else:
                        self.last_overlay_summary = RuleOverlaySummary(
                            status=recon_outcome.status,
                            language=profile.name,
                            cache_hit=recon_outcome.cache_hit,
                            fallback_reason=recon_outcome.fallback_reason,
                            model_used=recon_outcome.model_used,
                        )
                stage_timings["RECON"] = _elapsed_ms(t_recon)

            # --- Stage 2: SCAN ---
            t_scan = time.monotonic_ns()
            bundle_override = effective_rule_bundle if active_overlay_hash is not None else None
            if shard_by_subdir:
                scan_result = run_sharded_scan(
                    self.runner,
                    resolved_target,
                    full_staging=staging,
                    rule_paths=effective_rules,
                    base_dir=base_dir,
                    include_subdirs=include_subdirs,
                    output_dir=output_dir,
                    cache_path=resolved_cache_path,
                    command_builder=command_builder,
                    skip_binary_check=skip_binary_check,
                    yasa_version_override=yasa_version_override,
                    profile=profile,
                    rule_bundle_override=bundle_override,
                )
            else:
                scan_result = self.runner.run_scan(
                    resolved_target,
                    rule_paths=effective_rules,
                    base_dir=base_dir,
                    include_subdirs=include_subdirs,
                    output_dir=output_dir,
                    cache_path=resolved_cache_path,
                    staging=staging,
                    command_builder=command_builder,
                    skip_binary_check=skip_binary_check,
                    yasa_version_override=yasa_version_override,
                    profile=profile,
                    rule_bundle_override=bundle_override,
                )
            stage_timings["SCAN"] = _elapsed_ms(t_scan)

            diagnostics = scan_result.diagnostics
            findings = list(scan_result.findings)
            scan_status = diagnostics.run_status

            # Non-recoverable non-timeout scan failure: never disguise as clean 0 findings
            if scan_status in {"CONFIG_ERROR", "ENGINE_ERROR", "INVALID_OUTPUT"}:
                t_rep = time.monotonic_ns()
                stage_timings["REPORT"] = _elapsed_ms(t_rep)
                return AuditReport(
                    schema_version=SCHEMA_VERSION,
                    audit_mode=self.settings.audit_mode,
                    run_id=run_id,
                    created_at=created_at,
                    app_version=__version__,
                    yasa_version=diagnostics.yasa_version,
                    target_repo_name=target_name,
                    repo_fingerprint=staging.repo_fingerprint,
                    config_fingerprint=self.settings.config_fingerprint(),
                    rule_manifest=scan_result.rule_manifest or effective_rule_bundle.manifest,
                    playbook_hashes=playbooks.hashes,
                    run_status=scan_status,
                    scan_diagnostics=diagnostics,
                    findings=[],
                    slices_summary=[],
                    verdicts=[],
                    telemetry=self._build_telemetry(gateway, stage_timings),
                )

            if is_agent_profile and caseboard_store is not None and agent_quota is not None:
                # Stage 3: 0-Token Signal Scorer + Channel B fallback (unless explicitly off)
                if self.settings.sink_fallback_mode != "off":
                    fb_res = scan_deterministic_sink_fallback(
                        sandbox,
                        effective_rule_bundle.merged_rules,
                        target_files=None,
                        existing_channel_a=findings,
                        max_candidates=max(self.settings.max_fallback_candidates, 25),
                    )
                    if fb_res.findings:
                        findings.extend(fb_res.findings)

                t_sig = time.monotonic_ns()
                signals = score_repository_signals(
                    sandbox, archetype=caseboard_store.repo_archetype
                )
                stage_timings["SIGNAL_SCORER"] = _elapsed_ms(t_sig)

                if not offline and gateway is None:
                    gateway = TieredModelGateway(
                        self.settings, target=resolved_target, offline=offline
                    )
                    owns_gateway = True
                    caseboard_store._redact_text = gateway.redact_text

                bundle_hash = (
                    scan_result.rule_manifest or effective_rule_bundle.manifest
                ).rule_bundle_hash
                agent_out = run_agent_investigation_stages(
                    settings=self.settings,
                    store=caseboard_store,
                    gateway=gateway,
                    sandbox=sandbox,
                    verifier=self.verifier,
                    repo_fingerprint=staging.repo_fingerprint,
                    rule_bundle_hash=bundle_hash,
                    findings=findings,
                    signals=signals,
                    quota=agent_quota,
                    offline=offline,
                )
                stage_timings.update(agent_out.stage_timings_ms)
                self.last_caseboard_report = agent_out.caseboard_report

                t_rep = time.monotonic_ns()
                tel = self._build_telemetry(
                    gateway,
                    stage_timings,
                    hallucination_rejected_count=sum(
                        1 for v in agent_out.verdicts if v.hallucination_rejected
                    ),
                )
                final_status: RunStatus = (
                    "PARTIAL"
                    if (
                        scan_status in {"PARTIAL", "TIMED_OUT"}
                        or tel.budget_tripped
                        or any(
                            h.status == "DROPPED_GLOBAL_BUDGET"
                            for h in agent_out.caseboard_report.hypotheses
                        )
                    )
                    else "COMPLETED"
                )
                stage_timings["REPORT"] = _elapsed_ms(t_rep)
                tel = tel.model_copy(update={"stage_timings_ms": stage_timings})
                return AuditReport(
                    schema_version=SCHEMA_VERSION,
                    audit_mode=self.settings.audit_mode,
                    run_id=run_id,
                    created_at=created_at,
                    app_version=__version__,
                    yasa_version=diagnostics.yasa_version,
                    target_repo_name=target_name,
                    repo_fingerprint=staging.repo_fingerprint,
                    config_fingerprint=self.settings.config_fingerprint(),
                    rule_manifest=scan_result.rule_manifest or effective_rule_bundle.manifest,
                    playbook_hashes=playbooks.hashes,
                    run_status=final_status,
                    scan_diagnostics=diagnostics,
                    findings=agent_out.findings,
                    slices_summary=[],
                    verdicts=agent_out.verdicts,
                    telemetry=tel,
                )

            # --- Channel B: 0-Token deterministic Sink fallback (timeout_only/auto/always/off) ---
            fb_mode = self.settings.sink_fallback_mode
            fb_target_files: tuple[str, ...] | None = None
            run_fallback = False
            fallback_reason = ""
            if fb_mode == "always":
                run_fallback = True
                fb_target_files = None
                fallback_reason = "always"
            elif fb_mode in {"timeout_only", "auto"}:
                if scan_status == "TIMED_OUT":
                    run_fallback = True
                    fb_target_files = None
                    fallback_reason = "full_timeout"
                elif scan_result.timed_out_shards:
                    run_fallback = True
                    fb_target_files = select_files_for_shards(
                        accessible_set, scan_result.timed_out_shards
                    )
                    fallback_reason = "shard_timeout"
                elif fb_mode == "auto" and not findings and scan_status in {"COMPLETED", "PARTIAL"}:
                    run_fallback = True
                    fb_target_files = None
                    fallback_reason = "zero_findings"

            fallback_added = 0
            if run_fallback:
                fb_res = scan_deterministic_sink_fallback(
                    sandbox,
                    effective_rule_bundle.merged_rules,
                    target_files=fb_target_files,
                    existing_channel_a=findings,
                    max_candidates=self.settings.max_fallback_candidates,
                )
                if fb_res.findings:
                    findings.extend(fb_res.findings)
                    fallback_added = len(fb_res.findings)
                if fallback_reason in {"full_timeout", "shard_timeout"} and (
                    fallback_added > 0 or fb_res.scan_limit_hit
                ):
                    extra_warnings = list(diagnostics.warnings)
                    extra_warnings.append(
                        f"Channel B sink fallback ({fallback_reason}) added "
                        f"{fallback_added} candidate(s) "
                        f"(matched={fb_res.total_matched_before_cap}, "
                        f"truncated={fb_res.truncated_by_cap})"
                    )
                    diagnostics = diagnostics.model_copy(update={"warnings": extra_warnings})

            # Full TIMED_OUT with 0 fallback candidates -> keep TIMED_OUT (exit 3), 0 LLM calls
            if scan_status == "TIMED_OUT" and not findings:
                t_rep = time.monotonic_ns()
                stage_timings["REPORT"] = _elapsed_ms(t_rep)
                return AuditReport(
                    schema_version=SCHEMA_VERSION,
                    audit_mode=self.settings.audit_mode,
                    run_id=run_id,
                    created_at=created_at,
                    app_version=__version__,
                    yasa_version=diagnostics.yasa_version,
                    target_repo_name=target_name,
                    repo_fingerprint=staging.repo_fingerprint,
                    config_fingerprint=self.settings.config_fingerprint(),
                    rule_manifest=scan_result.rule_manifest or effective_rule_bundle.manifest,
                    playbook_hashes=playbooks.hashes,
                    run_status="TIMED_OUT",
                    scan_diagnostics=diagnostics,
                    findings=[],
                    slices_summary=[],
                    verdicts=[],
                    telemetry=self._build_telemetry(gateway, stage_timings),
                )

            # Confirmed 0 findings: short-circuit directly to REPORT with 0 LLM calls
            # (If scan_status == "PARTIAL" due to parse_failures, keep root_status="PARTIAL")
            if not findings:
                t_rep = time.monotonic_ns()
                stage_timings["REPORT"] = _elapsed_ms(t_rep)
                tel = self._build_telemetry(gateway, stage_timings)
                zero_status: RunStatus = "PARTIAL" if tel.budget_tripped else scan_status
                return AuditReport(
                    schema_version=SCHEMA_VERSION,
                    audit_mode=self.settings.audit_mode,
                    run_id=run_id,
                    created_at=created_at,
                    app_version=__version__,
                    yasa_version=diagnostics.yasa_version,
                    target_repo_name=target_name,
                    repo_fingerprint=staging.repo_fingerprint,
                    config_fingerprint=self.settings.config_fingerprint(),
                    rule_manifest=scan_result.rule_manifest or effective_rule_bundle.manifest,
                    playbook_hashes=playbooks.hashes,
                    run_status=zero_status,
                    scan_diagnostics=diagnostics,
                    findings=[],
                    slices_summary=[],
                    verdicts=[],
                    telemetry=tel,
                )

            # --- Stage 3: SLICE (with hop.snippet masking for non-accessible files) ---
            t_slice = time.monotonic_ns()
            allowed_files = set(accessible_set)
            findings = [_mask_disallowed_hop_snippets(f, accessible_set) for f in findings]
            slices_by_id: dict[str, ContextSlice] = {}
            slices_summary: list[SliceSummary] = []
            for finding in findings:
                ctx_slice = self.slicer.slice_finding(
                    finding,
                    root_dir=staging.staging_dir,
                    allowed_files=allowed_files,
                )
                slices_by_id[finding.finding_id] = ctx_slice
                slices_summary.append(_to_slice_summary(ctx_slice))
            stage_timings["SLICE"] = _elapsed_ms(t_slice)

            # Prepare gateway only when findings exist and not offline
            if not offline and gateway is None:
                gateway = TieredModelGateway(self.settings, target=resolved_target, offline=offline)
                owns_gateway = True

            # --- Stages 4, 5, 6: PRE_FILTER -> CRITIC -> VERIFY_EVIDENCE ---
            t_prefilter_total = 0
            t_critic_total = 0
            t_verify_total = 0
            verdicts: list[AuditVerdict] = []
            empty_tool_counts: dict[str, int] = {}
            redacted_files_seen: set[str] = set()
            excluded_source_files = sum(
                1
                for rel in staging.model_excluded_reasons
                if any(rel.lower().endswith(ext) for ext in profile.source_extensions)
            )
            budget_exhausted = bool(gateway is not None and gateway.budget.budget_tripped)
            redacted_before = gateway.redaction_stats() if gateway is not None else (0, 0)
            bundle_hash = (
                scan_result.rule_manifest or effective_rule_bundle.manifest
            ).rule_bundle_hash
            extra_policy_parts: dict[str, str] = {
                "access_policy": ACCESS_POLICY_VERSION,
                "verifier": VERIFIER_VERSION,
            }
            overlay_cache_parts: dict[str, str] | None = None
            if active_overlay_hash is not None:
                extra_policy_parts["rule_overlay_hash"] = active_overlay_hash
                overlay_cache_parts = {"rule_overlay_hash": active_overlay_hash}

            for finding in findings:
                ctx_slice = slices_by_id[finding.finding_id]
                finding_rule_hash = compute_finding_rule_hash(
                    finding, effective_rule_bundle.merged_rules, bundle_hash
                )

                if offline:
                    verdicts.append(
                        AuditVerdict(
                            finding_id=finding.finding_id,
                            status="BUDGET_SKIPPED",
                            error_reason="Skipped LLM evaluation in --offline mode",
                            evidence=[],
                            checklist=[],
                            verification_status="NOT_APPLICABLE",
                        )
                    )
                    continue

                if budget_exhausted:
                    verdicts.append(
                        AuditVerdict(
                            finding_id=finding.finding_id,
                            status="BUDGET_SKIPPED",
                            error_reason="Skipped after run budget limit was tripped",
                            evidence=[],
                            checklist=[],
                            verification_status="NOT_APPLICABLE",
                        )
                    )
                    continue

                assert gateway is not None

                # Stage 4: PRE_FILTER (fast tier, optional if no fast endpoints or skipped)
                if not skip_prefilter and self.settings.fast and "prefilter" in playbooks.texts:
                    t_pf = time.monotonic_ns()
                    pf_prompt = _build_finding_prompt(
                        playbooks.texts["prefilter"], finding, ctx_slice
                    )
                    pf_cache = CacheContext(
                        repo_fingerprint=staging.repo_fingerprint,
                        rule_bundle_hash=finding_rule_hash,
                        finding_id=finding.finding_id,
                        stage="PRE_FILTER",
                        playbook_hash=playbooks.hashes["prefilter"],
                        schema_version=SCHEMA_VERSION,
                    )
                    try:
                        pf_resp = gateway.call_structured(
                            "fast",
                            pf_prompt,
                            PreFilterResponse,
                            cache_context=pf_cache,
                            temperature=0.0,
                            extra_cache_parts=extra_policy_parts,
                        )
                    except BudgetExceededError as exc:
                        t_prefilter_total += time.monotonic_ns() - t_pf
                        budget_exhausted = True
                        verdicts.append(
                            AuditVerdict(
                                finding_id=finding.finding_id,
                                status="BUDGET_SKIPPED",
                                error_reason=redact_log_text(str(exc)) or "Budget exceeded",
                                evidence=[],
                                checklist=[],
                                verification_status="NOT_APPLICABLE",
                            )
                        )
                        continue
                    except (SchemaValidationFailedError, ModelGatewayError) as exc:
                        t_prefilter_total += time.monotonic_ns() - t_pf
                        verdicts.append(
                            AuditVerdict(
                                finding_id=finding.finding_id,
                                status="LLM_ERROR",
                                error_reason=redact_log_text(f"PRE_FILTER failed: {exc}"),
                                evidence=[],
                                checklist=[],
                                verification_status="NOT_APPLICABLE",
                            )
                        )
                        continue

                    t_prefilter_total += time.monotonic_ns() - t_pf
                    if pf_resp.data.drop_as_false_positive:
                        verdicts.append(
                            AuditVerdict(
                                finding_id=finding.finding_id,
                                status="FALSE_POSITIVE",
                                confidence=pf_resp.data.confidence,
                                falsification_summary=f"[PRE_FILTER] {pf_resp.data.reason}",
                                remediation_suggestion=None,
                                model_used=pf_resp.model_used,
                                evidence=[],
                                checklist=[],
                                verification_status="NOT_APPLICABLE",
                                hallucination_rejected=False,
                                cache_hit=pf_resp.cache_hit,
                            )
                        )
                        continue

                # Stage 5 & 6: CRITIC + VERIFY_EVIDENCE
                critic_prompt = _build_finding_prompt(playbooks.texts["critic"], finding, ctx_slice)

                if self.settings.audit_mode == "agent":
                    agent_cache = CacheContext(
                        repo_fingerprint=staging.repo_fingerprint,
                        rule_bundle_hash=finding_rule_hash,
                        finding_id=finding.finding_id,
                        stage="CRITIC_AGENT",
                        playbook_hash=playbooks.hashes["critic"],
                        schema_version=SCHEMA_VERSION,
                    )
                    agent = BoundedCriticAgent(
                        gateway,
                        self.verifier,
                        max_steps=self.settings.critic_max_steps,
                        max_readonly_calls_per_turn=self.settings.max_readonly_calls_per_turn,
                        enable_fast_locator=self.settings.enable_fast_locator,
                        locator_max_steps=self.settings.locator_max_steps,
                        offline=offline,
                    )
                    outcome = agent.investigate(
                        finding=finding,
                        prompt=critic_prompt,
                        playbook=playbooks.texts["critic"].strip(),
                        sandbox=sandbox,
                        cache_context=agent_cache,
                        extra_cache_parts=overlay_cache_parts,
                    )
                    t_critic_total += outcome.critic_ns
                    t_verify_total += outcome.verify_ns
                    for tname, cnt in outcome.empty_result_counts.items():
                        empty_tool_counts[tname] = empty_tool_counts.get(tname, 0) + cnt
                    redacted_files_seen.update(outcome.redacted_files)
                    if outcome.budget_tripped:
                        budget_exhausted = True
                    verdicts.append(outcome.verdict)
                    continue

                critic_cache = CacheContext(
                    repo_fingerprint=staging.repo_fingerprint,
                    rule_bundle_hash=finding_rule_hash,
                    finding_id=finding.finding_id,
                    stage="CRITIC",
                    playbook_hash=playbooks.hashes["critic"],
                    schema_version=SCHEMA_VERSION,
                )

                repair_feedback: str | None = None
                had_hallucination_rejection = False
                final_verdict: AuditVerdict | None = None

                for attempt in range(2):
                    t_cr = time.monotonic_ns()
                    try:
                        cr_resp = gateway.call_structured(
                            "strong",
                            critic_prompt,
                            CriticResponse,
                            cache_context=critic_cache,
                            temperature=0.0,
                            repair_feedback=repair_feedback,
                            extra_cache_parts=extra_policy_parts,
                            store_in_cache=False,
                        )
                    except BudgetExceededError as exc:
                        t_critic_total += time.monotonic_ns() - t_cr
                        budget_exhausted = True
                        final_verdict = AuditVerdict(
                            finding_id=finding.finding_id,
                            status="BUDGET_SKIPPED",
                            error_reason=redact_log_text(str(exc)) or "Budget exceeded",
                            evidence=[],
                            checklist=[],
                            verification_status="NOT_APPLICABLE",
                            hallucination_rejected=had_hallucination_rejection,
                        )
                        break
                    except (SchemaValidationFailedError, ModelGatewayError) as exc:
                        t_critic_total += time.monotonic_ns() - t_cr
                        final_verdict = AuditVerdict(
                            finding_id=finding.finding_id,
                            status="LLM_ERROR",
                            error_reason=redact_log_text(f"CRITIC failed: {exc}"),
                            evidence=[],
                            checklist=[],
                            verification_status="NOT_APPLICABLE",
                            hallucination_rejected=had_hallucination_rejection,
                        )
                        break
                    t_critic_total += time.monotonic_ns() - t_cr

                    # Deterministic Evidence + Lightweight Anti-Placeholder Verification
                    t_vf = time.monotonic_ns()
                    raw_citations = [
                        EvidenceCitation(
                            file_path=item.file_path,
                            start_line=item.start_line,
                            end_line=item.end_line,
                            symbol_or_quote=item.symbol_or_quote,
                            reason=item.reason,
                            verified=False,
                        )
                        for item in cr_resp.data.evidence
                    ]
                    ver_result = self.verifier.verify(
                        raw_citations,
                        root_dir=staging.staging_dir,
                        allowed_files=allowed_files,
                        require_non_empty=(cr_resp.data.status == "HIGH_CONFIDENCE"),
                        redact_text=lambda s: gateway.redact_text(s, track_stats=False),
                        redact_file_text=lambda s, fp: gateway.redact_text(
                            s, file_path=fp, track_stats=False
                        ),
                    )
                    stub_failures = check_verdict_substance(
                        cr_resp.data.falsification_summary,
                        cr_resp.data.remediation_suggestion,
                        status=cr_resp.data.status,
                    )
                    t_verify_total += time.monotonic_ns() - t_vf

                    if ver_result.passed and not stub_failures:
                        if (
                            not cr_resp.cache_hit
                            and cr_resp.cache_key is not None
                            and not cr_resp.used_fallback
                        ):
                            gateway.persist_structured_cache(
                                cr_resp.cache_key,
                                cr_resp.data,
                                Usage(
                                    cr_resp.prompt_tokens,
                                    cr_resp.completion_tokens,
                                    cr_resp.total_tokens,
                                    cr_resp.usage_estimated,
                                ),
                            )
                        elif cr_resp.used_fallback:
                            gateway.cache.exclude()
                        final_verdict = AuditVerdict(
                            finding_id=finding.finding_id,
                            status=cr_resp.data.status,
                            confidence=cr_resp.data.confidence,
                            falsification_summary=cr_resp.data.falsification_summary,
                            remediation_suggestion=cr_resp.data.remediation_suggestion,
                            model_used=cr_resp.model_used,
                            evidence=ver_result.citations,
                            checklist=cr_resp.data.checklist,
                            verification_status="PASSED",
                            hallucination_rejected=had_hallucination_rejection,
                            cache_hit=cr_resp.cache_hit,
                        )
                        break

                    gateway.cache.exclude()
                    # Track citation hallucination rejection separately from stub/hollow rejects
                    if not ver_result.passed and ver_result.hallucination_rejected:
                        had_hallucination_rejection = True
                    all_failures = [*ver_result.failures, *stub_failures]
                    if attempt == 0:
                        failure_lines = "\n".join(f"- {msg}" for msg in all_failures)
                        if ver_result.passed and stub_failures:
                            repair_feedback = (
                                "Verdict substance verification failed (STUB_SUMMARY_REJECTED). "
                                "Replace any placeholder or empty stub text in "
                                "falsification_summary and remediation_suggestion with "
                                "substantive analysis grounded in the ContextSlice:\n"
                                f"{failure_lines}"
                            )
                        else:
                            repair_feedback = (
                                "Evidence verification failed against the actual source files. "
                                "Revise your citations using ONLY exact paths, 1-based line "
                                "ranges, and symbols/quotes present in the ContextSlice, and "
                                "provide substantive non-placeholder summary/remediation:\n"
                                f"{failure_lines}"
                            )
                        continue

                    # Second attempt also failed -> force downgrade to NEEDS_REVIEW_UNVERIFIED
                    final_verdict = AuditVerdict(
                        finding_id=finding.finding_id,
                        status="NEEDS_REVIEW_UNVERIFIED",
                        confidence=cr_resp.data.confidence,
                        falsification_summary=cr_resp.data.falsification_summary,
                        remediation_suggestion=cr_resp.data.remediation_suggestion,
                        model_used=cr_resp.model_used,
                        error_reason="; ".join(all_failures),
                        evidence=ver_result.citations,
                        checklist=cr_resp.data.checklist,
                        verification_status="FAILED",
                        hallucination_rejected=had_hallucination_rejection,
                        cache_hit=cr_resp.cache_hit,
                    )

                assert final_verdict is not None
                verdicts.append(final_verdict)

            stage_timings["PRE_FILTER"] = t_prefilter_total // 1_000_000
            stage_timings["CRITIC"] = t_critic_total // 1_000_000
            stage_timings["VERIFY_EVIDENCE"] = t_verify_total // 1_000_000

            # --- Stage 7: REPORT assembly ---
            t_rep = time.monotonic_ns()
            hallucination_rejected_count = sum(1 for v in verdicts if v.hallucination_rejected)
            if gateway is not None:
                gw_tel = gateway.telemetry_fields()
                telemetry = RunTelemetry(
                    stage_timings_ms=stage_timings,
                    llm_calls_used=int(gw_tel["llm_calls_used"]),  # type: ignore[arg-type]
                    llm_calls_limit=int(gw_tel["llm_calls_limit"]),  # type: ignore[arg-type]
                    tokens_by_tier=dict(gw_tel["tokens_by_tier"]),  # type: ignore[arg-type]
                    usage_status=gw_tel["usage_status"],  # type: ignore[arg-type]
                    cache_hits=int(gw_tel["cache_hits"]),  # type: ignore[arg-type]
                    cache_misses=int(gw_tel["cache_misses"]),  # type: ignore[arg-type]
                    hallucination_rejected_count=hallucination_rejected_count,
                    budget_tripped=bool(gw_tel["budget_tripped"]),
                )
            else:
                telemetry = self._empty_telemetry(stage_timings)

            has_incomplete_verdict = any(
                v.status in {"BUDGET_SKIPPED", "LLM_ERROR"} for v in verdicts
            )
            final_status: RunStatus = (
                "PARTIAL"
                if (
                    scan_status in {"PARTIAL", "TIMED_OUT"}
                    or telemetry.budget_tripped
                    or has_incomplete_verdict
                )
                else "COMPLETED"
            )
            stage_timings["REPORT"] = _elapsed_ms(t_rep)
            telemetry = telemetry.model_copy(update={"stage_timings_ms": stage_timings})
            gw_redacted_after = gateway.redaction_stats() if gateway is not None else (0, 0)
            gw_redacted_lines = max(0, gw_redacted_after[0] - redacted_before[0])
            gw_redacted_files = max(0, gw_redacted_after[1] - redacted_before[1])
            self.last_visibility_metrics = VisibilityMetrics(
                staging_excluded_source_files=excluded_source_files,
                tool_empty_result_counts=empty_tool_counts,
                redacted_lines_count=gw_redacted_lines,
                redacted_files_count=max(gw_redacted_files, len(redacted_files_seen)),
            )

            return AuditReport(
                schema_version=SCHEMA_VERSION,
                audit_mode=self.settings.audit_mode,
                run_id=run_id,
                created_at=created_at,
                app_version=__version__,
                yasa_version=diagnostics.yasa_version,
                target_repo_name=target_name,
                repo_fingerprint=staging.repo_fingerprint,
                config_fingerprint=self.settings.config_fingerprint(),
                rule_manifest=scan_result.rule_manifest or effective_rule_bundle.manifest,
                playbook_hashes=playbooks.hashes,
                run_status=final_status,
                scan_diagnostics=diagnostics,
                findings=findings,
                slices_summary=slices_summary,
                verdicts=verdicts,
                telemetry=telemetry,
            )
        finally:
            if overlay_temp_dir is not None:
                shutil.rmtree(overlay_temp_dir, ignore_errors=True)
            if memory is not None:
                memory.clear()
            if owns_gateway and gateway is not None:
                gateway.close()
            staging.cleanup()
