"""End-to-end orchestrator for --audit-profile agent (MAP -> PLAN -> INVESTIGATE -> VERIFY)."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass

from ..caseboard.schemas import (
    MAX_VERDICT_SUMMARY_CHARS,
    CaseboardReport,
    HypothesisRecord,
)
from ..caseboard.store import CaseboardStore
from ..config import Settings
from ..gateway import TieredModelGateway
from ..models import AuditVerdict, NormalizedFinding
from ..tools import StagingFileSandbox
from .falsifier import run_falsifier_pass
from .hypothesis_planner import HypothesisPlanner, PlannerOutcome
from .investigator import (
    INVESTIGATOR_MAX_STEPS,
    HypothesisInvestigationResult,
    HypothesisInvestigator,
    HypothesisVerdictSubmission,
    citations_to_anchors,
    verify_hypothesis_evidence,
)
from .schemas import CriticCitationPayload
from .scoped_budget import QuotaAllocation, ScopedBudgetView
from .signal_scorer import SignalCandidate
from .verifier import EvidenceVerifier

CONSECUTIVE_DISPROVED_EARLY_STOP = 3


def map_checker_id(hypothesis: HypothesisRecord) -> str:
    """Map active Caseboard hypothesis origin to AuditReport 1.2 checker_id."""
    if hypothesis.origin == "pivot":
        return "agent_pivot"
    return "agent_hypothesis"


def map_active_results_to_audit_entries(
    store: CaseboardStore,
    results: Sequence[HypothesisInvestigationResult],
) -> tuple[list[NormalizedFinding], list[AuditVerdict]]:
    """Map ONLY active result states (CONFIRMED/NEEDS_REVIEW/DISPROVED) into AuditReport 1.2.

    DROPPED_* hypotheses remain exclusively inside caseboard.json.
    """
    findings: list[NormalizedFinding] = []
    verdicts: list[AuditVerdict] = []

    for res in results:
        if res.status not in {"CONFIRMED", "NEEDS_REVIEW", "DISPROVED"}:
            continue
        hyp = store.get_hypothesis(res.hypothesis_id)
        if hyp is None:
            continue
        anchor = hyp.seed_anchors[0]
        checker_id = map_checker_id(hyp)
        finding = NormalizedFinding(
            finding_id=hyp.id,
            checker_id=checker_id,
            rule_name=hyp.title[:128],
            cwe_tag=hyp.vuln_class[:64],
            entrypoint_file=anchor.file_path,
            entrypoint_func=anchor.symbol or hyp.origin,
            entrypoint_attr="AgentPivot" if hyp.origin == "pivot" else "AgentHypothesis",
            sink_file=anchor.file_path,
            sink_line=anchor.line_start,
            sink_rule=hyp.origin,
            hops=[],
        )

        if res.status == "CONFIRMED" and res.verification_status == "PASSED":
            v_status = "HIGH_CONFIDENCE"
        elif res.status == "DISPROVED":
            v_status = "FALSE_POSITIVE"
        else:
            v_status = "NEEDS_REVIEW_UNVERIFIED"

        verdict = AuditVerdict(
            finding_id=hyp.id,
            status=v_status,
            confidence=res.confidence if res.confidence is not None else 0.5,
            falsification_summary=(res.verdict_summary or hyp.title)[:MAX_VERDICT_SUMMARY_CHARS],
            remediation_suggestion=(
                res.remediation_suggestion
                or "Review the anchored boundary and enforce explicit validation or allowlisting."
            )[:600],
            model_used=res.model_used or "offline-deterministic",
            error_reason=res.error_reason,
            evidence=res.evidence,
            checklist=res.checklist,
            verification_status=res.verification_status,
            hallucination_rejected=res.hallucination_rejected,
            cache_hit=res.cache_hit,
            investigation_trace=res.frozen_trace,
        )
        findings.append(finding)
        verdicts.append(verdict)

    return findings, verdicts


@dataclass(frozen=True, slots=True)
class AgentOrchestratorOutcome:
    caseboard_report: CaseboardReport
    findings: list[NormalizedFinding]
    verdicts: list[AuditVerdict]
    results: tuple[HypothesisInvestigationResult, ...]
    stage_timings_ms: dict[str, int]
    planner_outcome: PlannerOutcome
    budget_tripped: bool


def _deterministic_verify_pass(
    verifier: EvidenceVerifier,
    sandbox: StagingFileSandbox,
    gateway: TieredModelGateway | None,
    results: Sequence[HypothesisInvestigationResult],
) -> list[HypothesisInvestigationResult]:
    """Stage 6 strictly 0-Token deterministic verification pass."""
    verified: list[HypothesisInvestigationResult] = []
    for res in results:
        if res.status != "CONFIRMED":
            verified.append(res)
            continue
        sub = HypothesisVerdictSubmission(
            status="CONFIRMED",
            confidence=res.confidence if res.confidence is not None else 0.5,
            verdict_summary=res.verdict_summary or "Confirmed by investigator",
            remediation_suggestion=res.remediation_suggestion or "Enforce explicit validation.",
            evidence=[
                CriticCitationPayload(
                    file_path=ev.file_path,
                    start_line=ev.start_line,
                    end_line=ev.end_line,
                    symbol_or_quote=ev.symbol_or_quote,
                    reason=ev.reason,
                )
                for ev in res.evidence
            ],
            checklist=res.checklist,
        )
        ver_res = verify_hypothesis_evidence(verifier, sub, sandbox=sandbox, gateway=gateway)
        if ver_res.passed:
            verified.append(
                HypothesisInvestigationResult(
                    **{
                        **{f: getattr(res, f) for f in res.__dataclass_fields__},
                        "evidence": ver_res.citations,
                        "verification_status": "PASSED",
                    }
                )
            )
        else:
            verified.append(
                HypothesisInvestigationResult(
                    **{
                        **{f: getattr(res, f) for f in res.__dataclass_fields__},
                        "status": "NEEDS_REVIEW",
                        "evidence": ver_res.citations,
                        "verification_status": "FAILED",
                        "error_reason": "; ".join(ver_res.failures)[:200] or "VERIFY_FAILED",
                        "hollow_redacted_downgrade": ver_res.hollow_redacted,
                        "hallucination_rejected": (
                            res.hallucination_rejected or ver_res.hallucination_rejected
                        ),
                    }
                )
            )
    return verified


def run_agent_investigation_stages(
    *,
    settings: Settings,
    store: CaseboardStore,
    gateway: TieredModelGateway | None,
    sandbox: StagingFileSandbox,
    verifier: EvidenceVerifier,
    repo_fingerprint: str,
    rule_bundle_hash: str,
    findings: Sequence[NormalizedFinding],
    signals: Sequence[SignalCandidate],
    quota: QuotaAllocation,
    offline: bool = False,
) -> AgentOrchestratorOutcome:
    """Execute HYPOTHESIZE -> INVESTIGATE -> 0-Token VERIFY -> optional FALSIFIER."""
    timings: dict[str, int] = {}

    # Stage 4: HYPOTHESIZE
    t_plan = time.monotonic_ns()
    planner = HypothesisPlanner(gateway)
    if gateway is not None and not offline:
        hyp_stage_budget = ScopedBudgetView(
            gateway.budget,
            name="HYPOTHESIZE",
            max_tokens=quota.hypothesize_quota.max_tokens,
            max_calls=quota.hypothesize_quota.max_calls,
        )
        with hyp_stage_budget.bind_gateway(gateway):
            planner_outcome = planner.plan(
                store=store,
                archetype=store.repo_archetype,
                entry_surfaces=store.entry_surfaces,
                trust_boundaries=store.trust_boundaries,
                findings=findings,
                signals=signals,
                offline=offline,
                max_output_tokens=settings.max_output_tokens,
                repo_fingerprint=repo_fingerprint,
                rule_bundle_hash=rule_bundle_hash,
                include_entrypoints=settings.rule_overlay_include_entrypoints,
            )
    else:
        planner_outcome = planner.plan(
            store=store,
            archetype=store.repo_archetype,
            entry_surfaces=store.entry_surfaces,
            trust_boundaries=store.trust_boundaries,
            findings=findings,
            signals=signals,
            offline=True,
        )
    timings["HYPOTHESIZE"] = (time.monotonic_ns() - t_plan) // 1_000_000

    # Stage 5: INVESTIGATE (priority queue, max 8 total, early stop after 3 DISPROVED w/o pivot)
    t_inv = time.monotonic_ns()
    results: list[HypothesisInvestigationResult] = []
    investigated_count = 0
    disproved_streak_origins: list[str] = []
    reserve_fal_tokens = quota.falsifier_quota.max_tokens if settings.enable_falsifier else 0
    reserve_fal_calls = quota.falsifier_quota.max_calls if settings.enable_falsifier else 0

    investigate_budget = (
        ScopedBudgetView(
            gateway.budget,
            name="INVESTIGATE",
            max_tokens=quota.investigate_total_quota.max_tokens,
            max_calls=quota.investigate_total_quota.max_calls,
        )
        if gateway is not None and not offline
        else None
    )
    investigator = (
        HypothesisInvestigator(
            gateway,
            verifier,
            max_steps=INVESTIGATOR_MAX_STEPS,
            max_readonly_calls_per_turn=settings.max_readonly_calls_per_turn,
            enable_fast_locator=settings.enable_fast_locator,
            locator_max_steps=settings.locator_max_steps,
            offline=offline,
            max_output_tokens=settings.max_output_tokens,
            include_entrypoints=settings.rule_overlay_include_entrypoints,
        )
        if gateway is not None and not offline
        else None
    )

    if offline or gateway is None or investigator is None or not gateway.routes_for_tier("strong"):
        reason = "OFFLINE_MODE" if offline else "NO_STRONG_ENDPOINT"
        store.mark_remaining_global_budget_dropped(reason)
    else:
        assert investigate_budget is not None
        while investigated_count < quota.max_investigations:
            hyp = store.next_open_hypothesis()
            if hyp is None:
                break

            if not investigate_budget.can_start_work(
                min_tokens=1,
                min_calls=1,
                reserve_global_tokens=reserve_fal_tokens,
                reserve_global_calls=reserve_fal_calls,
            ):
                store.mark_remaining_global_budget_dropped(
                    "GLOBAL_OR_INVESTIGATE_BUDGET_INSUFFICIENT"
                )
                break

            store.mark_in_progress(hyp.id)
            hyp_budget = ScopedBudgetView(
                gateway.budget,
                name=f"HYPOTHESIS:{hyp.id}",
                max_tokens=quota.per_hypothesis_quota.max_tokens,
                max_calls=quota.per_hypothesis_quota.max_calls,
            )
            res = investigator.investigate(
                store=store,
                hypothesis=hyp,
                sandbox=sandbox,
                repo_fingerprint=repo_fingerprint,
                rule_bundle_hash=rule_bundle_hash,
                hyp_budget=hyp_budget,
                investigate_budget=investigate_budget,
                remaining_investigations=max(0, quota.max_investigations - investigated_count - 1),
            )
            investigated_count += 1
            store.update_hypothesis(
                hyp.id,
                status=res.status,
                steps_used=res.steps_used,
                tokens_used=res.tokens_used,
                llm_calls_used=res.llm_calls_used,
                drop_reason=res.error_reason if res.status.startswith("DROPPED_") else None,
                verdict_summary=res.verdict_summary,
                verified_citations=citations_to_anchors(res.evidence),
            )
            results.append(res)

            if res.global_budget_tripped or gateway.budget.budget_tripped:
                store.mark_remaining_global_budget_dropped("GLOBAL_BUDGET_TRIPPED")
                break

            # Consecutive DISPROVED early-stop gate:
            # - Reset whenever a pivot is spawned or a non-DISPROVED outcome arrives.
            # - Suppress early stop if the streak consists solely of agent_map heuristics
            #   while OPEN instrumented leads (yasa / sink_radar) remain in the queue.
            if res.pivots_spawned > 0:
                disproved_streak_origins.clear()
            elif res.status == "DISPROVED":
                disproved_streak_origins.append(hyp.origin)
                if (
                    settings.early_stop_disproved
                    and len(disproved_streak_origins) >= CONSECUTIVE_DISPROVED_EARLY_STOP
                ):
                    recent = disproved_streak_origins[-CONSECUTIVE_DISPROVED_EARLY_STOP:]
                    streak_has_instrumented = any(o in {"yasa", "sink_radar"} for o in recent)
                    has_open_instrumented = any(
                        h.status == "OPEN" and h.origin in {"yasa", "sink_radar"}
                        for h in store.hypotheses
                    )
                    if store.open_count() > 0 and not (
                        has_open_instrumented and not streak_has_instrumented
                    ):
                        stop_reason = (
                            f"Stopped after {len(disproved_streak_origins)} consecutive "
                            "DISPROVED hypotheses with no new pivots"
                        )
                        store.mark_early_stopped(stop_reason)
                        store.mark_remaining_early_stop_dropped(stop_reason)
                        break
            else:
                disproved_streak_origins.clear()

    timings["INVESTIGATE"] = (time.monotonic_ns() - t_inv) // 1_000_000

    # Stage 6: strictly 0-Token deterministic VERIFY
    t_ver = time.monotonic_ns()
    results = _deterministic_verify_pass(verifier, sandbox, gateway, results)
    for res in results:
        if res.status in {"CONFIRMED", "NEEDS_REVIEW", "DISPROVED"}:
            store.update_hypothesis(
                res.hypothesis_id,
                status=res.status,
                verdict_summary=res.verdict_summary,
                verified_citations=citations_to_anchors(res.evidence),
            )
    timings["VERIFY_EVIDENCE"] = (time.monotonic_ns() - t_ver) // 1_000_000

    # Optional FALSIFIER pass (Quota B only; reviews CONFIRMED entries at most once each)
    if settings.enable_falsifier and gateway is not None and not offline:
        t_fal = time.monotonic_ns()
        fal_budget = ScopedBudgetView(
            gateway.budget,
            name="FALSIFIER",
            max_tokens=quota.falsifier_quota.max_tokens,
            max_calls=quota.falsifier_quota.max_calls,
        )
        hyps_by_id = {h.id: h for h in store.hypotheses}
        results = run_falsifier_pass(
            gateway,
            hypotheses_by_id=hyps_by_id,
            results=results,
            falsifier_budget=fal_budget,
            max_output_tokens=settings.max_output_tokens,
        )
        for res in results:
            if res.status in {"CONFIRMED", "NEEDS_REVIEW", "DISPROVED"}:
                store.update_hypothesis(
                    res.hypothesis_id,
                    status=res.status,
                    verdict_summary=res.verdict_summary,
                    verified_citations=citations_to_anchors(res.evidence),
                )
        timings["FALSIFIER"] = (time.monotonic_ns() - t_fal) // 1_000_000

    report = store.to_report()
    audit_findings, audit_verdicts = map_active_results_to_audit_entries(store, results)
    budget_tripped = bool(gateway is not None and gateway.budget.budget_tripped)
    return AgentOrchestratorOutcome(
        caseboard_report=report,
        findings=audit_findings,
        verdicts=audit_verdicts,
        results=tuple(results),
        stage_timings_ms=timings,
        planner_outcome=planner_outcome,
        budget_tripped=budget_tripped,
    )
