"""Controlled multi-round RSI state machine with isolated candidate evaluation and shared budget."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .. import __version__
from ..artifacts import DEFAULT_PLAYBOOK_RELATIVE_PATHS, load_rule_bundle
from ..eval.baselines import RunBudgetLedger, evaluate_baseline
from ..eval.config import ExperimentSettings
from ..eval.dataset import LoadedBenchmark
from ..eval.models import (
    ArtifactPatch,
    BaselineResult,
    BaselineResultV1,
    CaseEvalOutcomeV1,
    EvolutionRunReport,
    EvolutionStopReason,
    ExperimentRunStatus,
    FailureAttribution,
    RoundRecord,
    UpstreamEngineLead,
)
from ..gateway import TieredModelGateway
from ..languages import (
    JAVASCRIPT_PROFILE,
    PYTHON_PROFILE,
    LanguageProfile,
    get_language_profile,
)
from ..runner import CommandBuilder
from ..security import RedactionError
from .agent_patcher import (
    BoundedEvolutionAgent,
    ProposalOutcome,
    resolve_case_language_profile,
    verify_manifest_train_holdout_isolation,
)
from .attribution import HoldoutLeakageError, attribute_train_failures
from .gatekeeper import (
    CommitAbortError,
    ReadBackFn,
    ReplaceFn,
    commit_accepted_patch,
    evaluate_gate_decision,
)
from .patcher import (
    ArtifactsSnapshot,
    ImmutableCoreViolationError,
    apply_and_precheck_candidate,
    create_candidate_workspace,
    propose_candidate_patch,
    snapshot_mutable_artifacts,
)

PatchProposerFn = Callable[
    [LoadedBenchmark, Sequence[FailureAttribution], ArtifactsSnapshot, set[str]],
    ArtifactPatch | None,
]


def _to_baseline_result_v1(result: BaselineResult) -> BaselineResultV1:
    """Project BaselineResult to frozen V1 nested schema for EvolutionRunReport 1.0."""
    v1_outcomes = [
        CaseEvalOutcomeV1(**item.model_dump(exclude={"language"})) for item in result.case_outcomes
    ]
    return BaselineResultV1(
        baseline=result.baseline,  # type: ignore[arg-type]
        rule_bundle_hash=result.rule_bundle_hash,
        playbook_hashes=dict(result.playbook_hashes),
        train=result.train,
        holdout=result.holdout,
        overall=result.overall,
        case_outcomes=v1_outcomes,
        total_tokens=result.total_tokens,
        llm_calls_used=result.llm_calls_used,
        tokens_by_tier=dict(result.tokens_by_tier),
        usage_status=result.usage_status,
        cache_hits=result.cache_hits,
        cache_misses=result.cache_misses,
    )


def _resolve_train_primary_profile(
    benchmark: LoadedBenchmark,
    language_setting: str,
) -> LanguageProfile:
    """Resolve primary Train-only language profile (Holdout cases NEVER influence Train config)."""
    if language_setting in ("python", "javascript"):
        return get_language_profile(language_setting)
    train_cases = [c for c in benchmark.manifest.cases if c.split == "train"]
    py_count = 0
    js_count = 0
    for case in train_cases:
        prof = resolve_case_language_profile(case)
        if prof.name == "javascript":
            js_count += 1
        else:
            py_count += 1
    if js_count > py_count:
        return JAVASCRIPT_PROFILE
    return PYTHON_PROFILE


def _collect_train_merged_rules(
    rule_files: Sequence[str],
    *,
    base_dir: Path,
    train_cases: Sequence,
) -> list[dict]:
    """Load merged rules strictly for languages present in Train cases (never Holdout)."""
    train_langs = {resolve_case_language_profile(c).name for c in train_cases} or {"python"}
    selected: list[str] = []
    for rel in sorted(rule_files):
        path = base_dir / rel
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(payload, list) and any(
            isinstance(entry, dict)
            and any(
                get_language_profile(lang).default_checker_id in (entry.get("checkerIds") or ())
                for lang in train_langs
            )
            for entry in payload
        ):
            selected.append(rel)
    use_files = selected if selected else sorted(rule_files)
    return load_rule_bundle(use_files, base_dir=base_dir).merged_rules


def _default_proposer(
    benchmark: LoadedBenchmark,
    attributions: Sequence[FailureAttribution],
    snapshot: ArtifactsSnapshot,
    attempted: set[str],
) -> ArtifactPatch | None:
    return propose_candidate_patch(
        benchmark, attributions, snapshot=snapshot, attempted_keys=attempted
    )


def run_controlled_evolution(
    benchmark: LoadedBenchmark,
    exp_settings: ExperimentSettings,
    *,
    repo_root: Path,
    max_rounds: int = 3,
    dry_run: bool = False,
    offline: bool = False,
    skip_prefilter: bool = False,
    transport: httpx.BaseTransport | None = None,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
    git_bin: str | None = None,
    patch_proposer: PatchProposerFn | None = None,
    replace_fn: ReplaceFn | None = None,
    read_back_fn: ReadBackFn | None = None,
    pre_commit_hook: Callable[[ArtifactPatch, ArtifactsSnapshot], None] | None = None,
) -> EvolutionRunReport:
    """Execute controlled RSI over mutable artifacts using isolated candidate copies."""
    run_id = uuid.uuid4().hex[:16]
    created_at = datetime.now(UTC)
    resolved_root = repo_root.resolve()
    proposer = patch_proposer or _default_proposer

    if max_rounds < 1:
        return EvolutionRunReport(
            schema_version="1.0",
            run_id=run_id,
            created_at=created_at,
            app_version=__version__,
            yasa_version=yasa_version_override,
            dataset_name=benchmark.manifest.dataset_name,
            dataset_fingerprint=benchmark.dataset_fingerprint,
            config_fingerprint=exp_settings.config_fingerprint(),
            run_status="CONFIG_ERROR",
            stop_reason="CONFIG_ERROR",
            dry_run=dry_run,
            initial_baseline=None,
            final_baseline=None,
            rounds=[],
            upstream_leads=[],
            total_tokens=0,
            total_llm_calls=0,
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            warnings=["max_rounds must be >= 1"],
        )

    audit_settings = exp_settings.audit_settings_for_budget(
        exp_settings.evolve_max_llm_calls,
        exp_settings.evolve_max_total_tokens,
    )

    with TieredModelGateway(
        audit_settings,
        transport=transport,
        sleep=lambda _: None,
        offline=offline,
    ) as gateway:
        ledger = RunBudgetLedger(gateway)
        run_cursor = ledger.cursor()
        warnings: list[str] = []
        rounds: list[RoundRecord] = []
        leads_by_id: dict[str, UpstreamEngineLead] = {}
        attempted_keys: set[str] = set()

        # Mandatory full-manifest Holdout source-overlap check BEFORE any baseline, attribution,
        # or LLM request (covers offline, deterministic, and agent branches uniformly).
        try:
            verify_manifest_train_holdout_isolation(benchmark)
        except HoldoutLeakageError as exc:
            total_usage = ledger.slice_since(run_cursor)
            return EvolutionRunReport(
                schema_version="1.0",
                run_id=run_id,
                created_at=created_at,
                app_version=__version__,
                yasa_version=yasa_version_override,
                dataset_name=benchmark.manifest.dataset_name,
                dataset_fingerprint=benchmark.dataset_fingerprint,
                config_fingerprint=exp_settings.config_fingerprint(),
                run_status="CONFIG_ERROR",
                stop_reason="CONFIG_ERROR",
                dry_run=dry_run,
                initial_baseline=None,
                final_baseline=None,
                rounds=[],
                upstream_leads=[],
                total_tokens=total_usage.total_tokens,
                total_llm_calls=total_usage.llm_calls_used,
                tokens_by_tier=total_usage.tokens_by_tier,
                usage_status=total_usage.usage_status,
                cache_hits=total_usage.cache_hits,
                cache_misses=total_usage.cache_misses,
                warnings=[str(exc)],
            )

        # Verify initial mutable artifacts snapshot before starting baseline
        try:
            current_snapshot = snapshot_mutable_artifacts(resolved_root)
        except Exception as exc:  # noqa: BLE001
            total_usage = ledger.slice_since(run_cursor)
            return EvolutionRunReport(
                schema_version="1.0",
                run_id=run_id,
                created_at=created_at,
                app_version=__version__,
                yasa_version=yasa_version_override,
                dataset_name=benchmark.manifest.dataset_name,
                dataset_fingerprint=benchmark.dataset_fingerprint,
                config_fingerprint=exp_settings.config_fingerprint(),
                run_status="CONFIG_ERROR",
                stop_reason="CONFIG_ERROR",
                dry_run=dry_run,
                initial_baseline=None,
                final_baseline=None,
                rounds=[],
                upstream_leads=[],
                total_tokens=total_usage.total_tokens,
                total_llm_calls=total_usage.llm_calls_used,
                tokens_by_tier=total_usage.tokens_by_tier,
                usage_status=total_usage.usage_status,
                cache_hits=total_usage.cache_hits,
                cache_misses=total_usage.cache_misses,
                warnings=[f"Failed to snapshot mutable artifacts: {exc}"],
            )

        # Round 0: evaluate initial baseline on isolated read-only copies (per-case language bucket)
        train_primary_profile = _resolve_train_primary_profile(benchmark, audit_settings.language)
        init_rule_files = sorted(
            k for k in current_snapshot.files if k.startswith("artifacts/rules/")
        )
        initial_eval = evaluate_baseline(
            "yasa_agent_round_0",
            benchmark,
            audit_settings,
            gateway=gateway,
            ledger=ledger,
            rule_paths=init_rule_files,
            playbook_paths=DEFAULT_PLAYBOOK_RELATIVE_PATHS,
            base_dir=resolved_root,
            offline=offline,
            skip_prefilter=skip_prefilter,
            command_builder=command_builder,
            skip_binary_check=skip_binary_check,
            yasa_version_override=yasa_version_override,
            git_bin=git_bin,
        )
        warnings.extend(initial_eval.warnings)
        initial_baseline: BaselineResult = initial_eval.result
        current_eval = initial_eval
        final_baseline: BaselineResult | None = initial_baseline
        yasa_version = initial_eval.yasa_version or yasa_version_override

        stop_reason: EvolutionStopReason = "DRY_RUN_COMPLETE" if dry_run else "MAX_ROUNDS_REACHED"
        run_status: ExperimentRunStatus = "COMPLETED"

        for round_index in range(1, max_rounds + 1):
            if ledger.budget_tripped:
                stop_reason = "BUDGET_EXHAUSTED"
                run_status = "PARTIAL"
                break

            round_cursor = ledger.cursor()
            try:
                current_snapshot = snapshot_mutable_artifacts(resolved_root)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"Round {round_index}: snapshot failed: {exc}")
                stop_reason = "ABORTED_ERROR"
                run_status = "ABORTED_ERROR"
                break

            # Strict Train-only case reports passed to attribution!
            train_reports = {
                cid: cr for cid, cr in current_eval.case_reports.items() if cr.case.split == "train"
            }
            cur_rule_files = sorted(
                k for k in current_snapshot.files if k.startswith("artifacts/rules/")
            )
            cur_merged_rules = _collect_train_merged_rules(
                cur_rule_files,
                base_dir=resolved_root,
                train_cases=[cr.case for cr in train_reports.values()],
            )

            try:
                attr_res = attribute_train_failures(
                    benchmark,
                    train_reports,
                    merged_rules=cur_merged_rules,
                    gateway=(None if offline else gateway),
                    git_bin=git_bin,
                )
            except HoldoutLeakageError as exc:
                warnings.append(str(exc))
                stop_reason = "CONFIG_ERROR"
                run_status = "CONFIG_ERROR"
                break

            for lead in attr_res.upstream_leads:
                leads_by_id[lead.lead_id] = lead

            if ledger.budget_tripped:
                stop_reason = "BUDGET_EXHAUSTED"
                run_status = "PARTIAL"
                break

            candidate: ArtifactPatch | None = None
            prop_outcome: ProposalOutcome | None = None

            if patch_proposer is not None:
                candidate = proposer(
                    benchmark, attr_res.attributions, current_snapshot, attempted_keys
                )
            elif (
                not offline
                and exp_settings.proposer_mode == "agent"
                and bool(audit_settings.strong)
            ):
                evo_agent = BoundedEvolutionAgent(
                    gateway,
                    max_steps=exp_settings.evolve_agent_max_steps,
                    max_readonly_calls_per_turn=audit_settings.max_readonly_calls_per_turn,
                )
                try:
                    prop_outcome = evo_agent.propose(
                        benchmark,
                        attr_res.attributions,
                        current_snapshot,
                        attempted_keys,
                        repo_root=resolved_root,
                        profile=train_primary_profile,
                        git_bin=git_bin,
                    )
                except HoldoutLeakageError as exc:
                    warnings.append(str(exc))
                    stop_reason = "CONFIG_ERROR"
                    run_status = "CONFIG_ERROR"
                    break
                except RedactionError as exc:
                    warnings.append(f"Round {round_index}: redaction failure: {exc}")
                    stop_reason = "ABORTED_ERROR"
                    run_status = "ABORTED_ERROR"
                    break

                if prop_outcome.status == "PROPOSED":
                    candidate = prop_outcome.patch
                elif prop_outcome.status == "BUDGET_EXCEEDED":
                    warnings.append(f"Round {round_index}: {prop_outcome.reason}")
                    stop_reason = "BUDGET_EXHAUSTED"
                    run_status = "PARTIAL"
                    break
                elif prop_outcome.status == "REJECTED_PRECHECK":
                    r_usage = ledger.slice_since(round_cursor)
                    warnings.append(f"Round {round_index}: {prop_outcome.reason}")
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=None,
                            decision="REJECTED_PRECHECK",
                            decision_reason=prop_outcome.reason,
                            committed=False,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=current_snapshot.rule_bundle_hash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            train_metrics=None,
                            holdout_metrics=None,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    continue
                elif prop_outcome.status == "FALLBACK_NEEDED":
                    warnings.append(
                        f"Round {round_index}: evolution agent fallback ({prop_outcome.reason})"
                    )
                    candidate = _default_proposer(
                        benchmark, attr_res.attributions, current_snapshot, attempted_keys
                    )
                else:
                    candidate = None
            else:
                candidate = _default_proposer(
                    benchmark, attr_res.attributions, current_snapshot, attempted_keys
                )

            if ledger.budget_tripped:
                stop_reason = "BUDGET_EXHAUSTED"
                run_status = "PARTIAL"
                break

            if candidate is None:
                r_usage = ledger.slice_since(round_cursor)
                rounds.append(
                    RoundRecord(
                        round_index=round_index,
                        attributions=attr_res.attributions,
                        candidate_patch=None,
                        decision="NO_CANDIDATE",
                        decision_reason="No actionable non-engine-gap train failures remaining",
                        committed=False,
                        before_rule_hash=current_snapshot.rule_bundle_hash,
                        after_rule_hash=current_snapshot.rule_bundle_hash,
                        before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                        after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                        train_metrics=None,
                        holdout_metrics=None,
                        tokens_used=r_usage.total_tokens,
                        llm_calls_used=r_usage.llm_calls_used,
                        tokens_by_tier=r_usage.tokens_by_tier,
                        usage_status=r_usage.usage_status,
                        cache_hits=r_usage.cache_hits,
                        cache_misses=r_usage.cache_misses,
                    )
                )
                stop_reason = "CONVERGED"
                break

            # Stage & evaluate candidate ONLY inside isolated temp CandidateWorkspace!
            with create_candidate_workspace(current_snapshot) as workspace:
                try:
                    precheck_ok, precheck_reason, _cand_rhash, _cand_phash = (
                        apply_and_precheck_candidate(workspace, candidate, repo_root=resolved_root)
                    )
                except ImmutableCoreViolationError as exc:
                    r_usage = ledger.slice_since(round_cursor)
                    warnings.append(f"Round {round_index}: {exc}")
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=candidate,
                            decision="REJECTED_PRECHECK",
                            decision_reason=f"immutable_core_violation: {exc}",
                            committed=False,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=current_snapshot.rule_bundle_hash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            train_metrics=None,
                            holdout_metrics=None,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    continue

                if not precheck_ok:
                    r_usage = ledger.slice_since(round_cursor)
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=candidate,
                            decision="REJECTED_PRECHECK",
                            decision_reason=precheck_reason,
                            committed=False,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=current_snapshot.rule_bundle_hash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            train_metrics=None,
                            holdout_metrics=None,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    continue

                cand_rule_files = sorted(
                    f"artifacts/rules/{p.name}"
                    for p in (workspace.temp_artifacts_root / "rules").iterdir()
                    if p.is_file() and p.name.endswith(".json")
                )
                try:
                    cand_eval = evaluate_baseline(
                        "yasa_agent_round_n",
                        benchmark,
                        audit_settings,
                        gateway=gateway,
                        ledger=ledger,
                        rule_paths=cand_rule_files,
                        playbook_paths=DEFAULT_PLAYBOOK_RELATIVE_PATHS,
                        base_dir=workspace.temp_root,
                        offline=offline,
                        skip_prefilter=skip_prefilter,
                        command_builder=command_builder,
                        skip_binary_check=skip_binary_check,
                        yasa_version_override=yasa_version_override,
                        git_bin=git_bin,
                    )
                except Exception as exc:  # noqa: BLE001
                    r_usage = ledger.slice_since(round_cursor)
                    warnings.append(f"Round {round_index}: candidate evaluation crashed: {exc}")
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=candidate,
                            decision=None,
                            decision_reason=f"candidate_evaluation_error: {exc}",
                            committed=False,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=current_snapshot.rule_bundle_hash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            train_metrics=None,
                            holdout_metrics=None,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    stop_reason = "ABORTED_ERROR"
                    run_status = "ABORTED_ERROR"
                    break

                decision, reason = evaluate_gate_decision(
                    current_eval.result,
                    cand_eval.result,
                    budget_tripped=ledger.budget_tripped,
                )

                if decision == "ROLLED_BACK":
                    r_usage = ledger.slice_since(round_cursor)
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=candidate,
                            decision="ROLLED_BACK",
                            decision_reason=reason,
                            committed=False,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=current_snapshot.rule_bundle_hash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            train_metrics=cand_eval.result.train,
                            holdout_metrics=cand_eval.result.holdout,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    if ledger.budget_tripped:
                        stop_reason = "BUDGET_EXHAUSTED"
                        run_status = "PARTIAL"
                        break
                    continue

                # Decision == ACCEPTED
                if dry_run:
                    r_usage = ledger.slice_since(round_cursor)
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=candidate,
                            decision="ACCEPTED",
                            decision_reason=f"dry_run_simulated_accept: {reason}",
                            committed=False,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=current_snapshot.rule_bundle_hash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            train_metrics=cand_eval.result.train,
                            holdout_metrics=cand_eval.result.holdout,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    continue

                # Single-writer commit into real mutable artifacts
                if pre_commit_hook is not None:
                    pre_commit_hook(candidate, current_snapshot)

                try:
                    new_rule_hash, new_pb_hashes = commit_accepted_patch(
                        candidate,
                        snapshot=current_snapshot,
                        replace_fn=replace_fn or _os_replace,
                        read_back_fn=read_back_fn,
                    )
                except CommitAbortError as exc:
                    r_usage = ledger.slice_since(round_cursor)
                    warnings.append(
                        f"Round {round_index} commit aborted at {exc.stage} "
                        f"(replaced={exc.replaced}): {exc.detail}"
                    )
                    committed_state: bool | None = None if exc.replaced else False
                    after_rhash: str | None = (
                        None
                        if (exc.replaced and candidate.patch_kind == "rule_json")
                        else current_snapshot.rule_bundle_hash
                    )
                    after_phash: dict[str, str] | None = (
                        None
                        if (exc.replaced and candidate.patch_kind == "playbook_md")
                        else dict(current_snapshot.playbook_hashes)
                    )
                    rounds.append(
                        RoundRecord(
                            round_index=round_index,
                            attributions=attr_res.attributions,
                            candidate_patch=candidate,
                            decision="ACCEPTED",
                            decision_reason=f"commit_aborted ({exc.stage}): {exc.detail}",
                            committed=committed_state,
                            before_rule_hash=current_snapshot.rule_bundle_hash,
                            after_rule_hash=after_rhash,
                            before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                            after_playbook_hashes=after_phash,
                            train_metrics=cand_eval.result.train,
                            holdout_metrics=cand_eval.result.holdout,
                            tokens_used=r_usage.total_tokens,
                            llm_calls_used=r_usage.llm_calls_used,
                            tokens_by_tier=r_usage.tokens_by_tier,
                            usage_status=r_usage.usage_status,
                            cache_hits=r_usage.cache_hits,
                            cache_misses=r_usage.cache_misses,
                        )
                    )
                    if exc.replaced:
                        final_baseline = None
                    stop_reason = "ABORTED_ERROR"
                    run_status = "ABORTED_ERROR"
                    break

                r_usage = ledger.slice_since(round_cursor)
                rounds.append(
                    RoundRecord(
                        round_index=round_index,
                        attributions=attr_res.attributions,
                        candidate_patch=candidate,
                        decision="ACCEPTED",
                        decision_reason=reason,
                        committed=True,
                        before_rule_hash=current_snapshot.rule_bundle_hash,
                        after_rule_hash=new_rule_hash,
                        before_playbook_hashes=dict(current_snapshot.playbook_hashes),
                        after_playbook_hashes=new_pb_hashes,
                        train_metrics=cand_eval.result.train,
                        holdout_metrics=cand_eval.result.holdout,
                        tokens_used=r_usage.total_tokens,
                        llm_calls_used=r_usage.llm_calls_used,
                        tokens_by_tier=r_usage.tokens_by_tier,
                        usage_status=r_usage.usage_status,
                        cache_hits=r_usage.cache_hits,
                        cache_misses=r_usage.cache_misses,
                    )
                )
                current_eval = cand_eval
                final_baseline = cand_eval.result

        total_usage = ledger.slice_since(run_cursor)
        if run_status == "COMPLETED":
            has_partial = (
                ledger.budget_tripped
                or initial_baseline.overall.eval_error_count > 0
                or initial_baseline.overall.budget_skipped_count > 0
                or (
                    final_baseline is not None
                    and (
                        final_baseline.overall.eval_error_count > 0
                        or final_baseline.overall.budget_skipped_count > 0
                    )
                )
            )
            if has_partial:
                run_status = "PARTIAL"

    return EvolutionRunReport(
        schema_version="1.0",
        run_id=run_id,
        created_at=created_at,
        app_version=__version__,
        yasa_version=yasa_version,
        dataset_name=benchmark.manifest.dataset_name,
        dataset_fingerprint=benchmark.dataset_fingerprint,
        config_fingerprint=exp_settings.config_fingerprint(),
        run_status=run_status,
        stop_reason=stop_reason,
        dry_run=dry_run,
        initial_baseline=_to_baseline_result_v1(initial_baseline),
        final_baseline=(
            _to_baseline_result_v1(final_baseline) if final_baseline is not None else None
        ),
        rounds=rounds,
        upstream_leads=[leads_by_id[k] for k in sorted(leads_by_id)],
        total_tokens=total_usage.total_tokens,
        total_llm_calls=total_usage.llm_calls_used,
        tokens_by_tier=total_usage.tokens_by_tier,
        usage_status=total_usage.usage_status,
        cache_hits=total_usage.cache_hits,
        cache_misses=total_usage.cache_misses,
        warnings=warnings,
    )


def _os_replace(src: str | Path, dst: str | Path) -> None:
    import os

    os.replace(src, dst)
