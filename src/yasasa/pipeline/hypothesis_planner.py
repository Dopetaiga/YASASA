"""Stage 4 HypothesisPlanner with deterministic priority formula and full attribution."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..caseboard.dedup import (
    normalize_dedup_file,
    normalize_vuln_class,
    validate_accessible_repo_path,
)
from ..caseboard.schemas import (
    MAX_INITIAL_HYPOTHESES,
    AnchorRef,
    Archetype,
    EntrySurface,
    HypothesisOrigin,
    HypothesisRecord,
    PlannerTier,
    TrustBoundary,
    UnselectedReason,
    UnselectedSignal,
)
from ..caseboard.store import CaseboardStore
from ..gateway import (
    CacheContext,
    ModelGatewayError,
    SchemaValidationFailedError,
    TieredModelGateway,
)
from ..gateway.budget import Usage
from ..gateway.errors import BudgetExceededError
from ..models import NormalizedFinding, combined_sha256
from ..runner.sink_fallback import FALLBACK_CHECKER_ID
from ..runner.staging import ACCESS_POLICY_VERSION
from ..security import (
    REDACTION_POLICY_VERSION,
    RedactionError,
    contains_unredacted_credential,
    redact_log_text,
)
from ..tools import TOOL_IMPL_VERSION
from .signal_scorer import SignalCandidate

TOP_CHANNEL_B_FOR_PLANNER = 20
INSTRUMENTED_ORIGIN_FLOOR = 2
HYPOTHESIS_PLANNER_PLAYBOOK_VERSION = "hypothesis_planner_v1"
HYPOTHESIS_PLAN_CACHE_SCHEMA_VERSION: Literal["hypothesis_plan_cache_v1"] = (
    "hypothesis_plan_cache_v1"
)
_INSTRUMENTED_SOURCES: frozenset[str] = frozenset({"yasa", "sink_radar"})

_TIER_BASE: dict[PlannerTier, int] = {
    "critical": 70,
    "high": 50,
    "medium": 30,
}
_ORIGIN_WEIGHT: dict[HypothesisOrigin, int] = {
    "yasa": 15,
    "pivot": 10,
    "sink_radar": 8,
    "agent_map": 5,
}


def compute_priority(
    planner_tier: PlannerTier,
    origin: HypothesisOrigin,
    *,
    signal_bonus: int = 0,
    same_dir_has_open: bool = False,
) -> int:
    """Compute deterministic hypothesis priority clamped to 1..100."""
    clamped_bonus = max(0, min(15, signal_bonus))
    penalty = 5 if same_dir_has_open else 0
    raw = _TIER_BASE[planner_tier] + _ORIGIN_WEIGHT[origin] + clamped_bonus - penalty
    return max(1, min(100, raw))


def _instrumented_danger_rank(vuln_class: str) -> int:
    norm = normalize_vuln_class(vuln_class)
    if norm in {"cwe-78", "cwe-88", "cwe-94"}:
        return 0
    if norm == "cwe-918":
        return 1
    if norm == "cwe-22":
        return 2
    return 3


def _parent_dir(rel_path: str) -> str:
    parent = str(PurePosixPath(normalize_dedup_file(rel_path)).parent)
    return "" if parent == "." else parent


class PlannedHypothesisDraft(BaseModel):
    """One structured hypothesis proposed by HypothesisPlanner."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    title: str = Field(min_length=1, max_length=160)
    vuln_class: str = Field(min_length=1, max_length=64)
    origin: HypothesisOrigin
    planner_tier: PlannerTier
    attacker_premise: str = Field(min_length=1, max_length=400)
    expected_failure: str = Field(min_length=1, max_length=400)
    seed_file: str = Field(min_length=1, max_length=260)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    target_symbol: str | None = Field(default=None, max_length=128)
    source_ids: list[str] = Field(default_factory=list)


class UnselectedAttribution(BaseModel):
    """Attribution entry returned by the planner for an unselected Ch A / Ch B / signal item."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    source_id: str = Field(min_length=1, max_length=128)
    reason: Literal["MERGED", "LOW_RISK", "DUPLICATE"]
    merged_into_index: int | None = Field(default=None, ge=0)


class HypothesisPlanResponse(BaseModel):
    """Structured output contract for HypothesisPlanner (K_init <= 5)."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    hypotheses: list[PlannedHypothesisDraft] = Field(
        default_factory=list, max_length=MAX_INITIAL_HYPOTHESES
    )
    unselected: list[UnselectedAttribution] = Field(default_factory=list)


class CachedHypothesisPlan(BaseModel):
    """Strictly validated replayable raw planner output (post-processing always re-runs)."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    schema_version: Literal["hypothesis_plan_cache_v1"] = HYPOTHESIS_PLAN_CACHE_SCHEMA_VERSION
    plan: HypothesisPlanResponse


@dataclass(frozen=True, slots=True)
class PlannerOutcome:
    """Result of running HypothesisPlanner (with deterministic fallback metadata)."""

    enqueued: tuple[HypothesisRecord, ...]
    unselected: tuple[UnselectedSignal, ...]
    used_fallback: bool = False
    fallback_reason: str | None = None
    budget_tripped: bool = False
    cache_hit: bool = False


def build_hypothesis_plan_cache_key(
    gateway: TieredModelGateway,
    *,
    repo_fingerprint: str | None,
    rule_bundle_hash: str | None,
    prompt: str,
    max_output_tokens: int | None,
    include_entrypoints: bool = False,
) -> tuple[str | None, str | None]:
    """Compute a strict cache key for Stage 4 HYPOTHESIZE raw planner responses."""
    if not repo_fingerprint or not rule_bundle_hash:
        return None, None
    routes = gateway.routes_for_tier("strong")
    if not routes:
        return None, None
    primary = routes[0]
    ep_identity = gateway.endpoint_identity(primary)
    model_label = gateway.redact_text(primary.model, track_stats=False)
    cache_ctx = CacheContext(
        repo_fingerprint=repo_fingerprint,
        rule_bundle_hash=rule_bundle_hash,
        finding_id=HYPOTHESIS_PLAN_CACHE_SCHEMA_VERSION,
        stage="HYPOTHESIZE",
        playbook_hash=hashlib.sha256(
            HYPOTHESIS_PLANNER_PLAYBOOK_VERSION.encode("utf-8")
        ).hexdigest(),
        schema_version=HYPOTHESIS_PLAN_CACHE_SCHEMA_VERSION,
    )
    redacted_messages = [
        {"role": "user", "content": gateway.redact_text(prompt, track_stats=False)}
    ]
    hash_parts: list[Any] = [
        HYPOTHESIS_PLAN_CACHE_SCHEMA_VERSION,
        ep_identity,
        ACCESS_POLICY_VERSION,
        REDACTION_POLICY_VERSION,
        TOOL_IMPL_VERSION,
        MAX_INITIAL_HYPOTHESES,
        INSTRUMENTED_ORIGIN_FLOOR,
        gateway.effective_output_limit(max_output_tokens),
        0.0,
        primary.reasoning_effort,
        redacted_messages,
    ]
    if include_entrypoints:
        hash_parts.append({"include_entrypoints": True})
    return cache_ctx.key(ep_identity, combined_sha256(*hash_parts)), model_label


@dataclass(frozen=True, slots=True)
class _InputSignalItem:
    source_id: str
    source: Literal["yasa", "sink_radar", "signal_scorer"]
    file_path: str
    line_start: int
    line_end: int
    vuln_class: str
    symbol: str | None
    bonus: int
    summary: str


def _build_planner_inputs(
    findings: Sequence[NormalizedFinding],
    signals: Sequence[SignalCandidate],
) -> tuple[list[_InputSignalItem], list[UnselectedSignal]]:
    """Split Ch A (all), Ch B (Top-20; 21+ BELOW_PREFILTER_CUTOFF), and Signal Scorer items."""
    ch_a: list[NormalizedFinding] = []
    ch_b: list[NormalizedFinding] = []
    for f in findings:
        if f.checker_id == FALLBACK_CHECKER_ID:
            ch_b.append(f)
        else:
            ch_a.append(f)

    items: list[_InputSignalItem] = []
    cutoff_unselected: list[UnselectedSignal] = []

    for f in ch_a:
        items.append(
            _InputSignalItem(
                source_id=f"ch_a:{f.finding_id}",
                source="yasa",
                file_path=normalize_dedup_file(f.sink_file),
                line_start=max(1, f.sink_line),
                line_end=max(1, f.sink_line),
                vuln_class=f.cwe_tag,
                symbol=f.entrypoint_func or None,
                bonus=15,
                summary=(
                    f"{f.rule_name} "
                    f"({f.entrypoint_file}:{f.entrypoint_func} -> {f.sink_file}:{f.sink_line})"
                ),
            )
        )

    for idx, f in enumerate(ch_b):
        if idx < TOP_CHANNEL_B_FOR_PLANNER:
            items.append(
                _InputSignalItem(
                    source_id=f"ch_b:{f.finding_id}",
                    source="sink_radar",
                    file_path=normalize_dedup_file(f.sink_file),
                    line_start=max(1, f.sink_line),
                    line_end=max(1, f.sink_line),
                    vuln_class=f.cwe_tag,
                    symbol=f.sink_rule or None,
                    bonus=8,
                    summary=f"sink_fallback {f.cwe_tag} at {f.sink_file}:{f.sink_line}",
                )
            )
        else:
            cutoff_unselected.append(
                UnselectedSignal(
                    source="sink_radar",
                    file_path=normalize_dedup_file(f.sink_file),
                    line_start=max(1, f.sink_line),
                    vuln_class=f.cwe_tag[:64],
                    reason="BELOW_PREFILTER_CUTOFF",
                )
            )

    for idx, sig in enumerate(signals):
        items.append(
            _InputSignalItem(
                source_id=f"sig:{idx}",
                source="signal_scorer",
                file_path=normalize_dedup_file(sig.file_path),
                line_start=sig.line_start,
                line_end=sig.line_end,
                vuln_class=sig.vuln_class,
                symbol=sig.symbol,
                bonus=max(0, min(15, sig.score)),
                summary=sig.reason,
            )
        )

    return items, cutoff_unselected


def _deterministic_fallback_plan(
    store: CaseboardStore,
    items: Sequence[_InputSignalItem],
    cutoff_unselected: Sequence[UnselectedSignal],
    *,
    reason: str,
    budget_tripped: bool = False,
) -> PlannerOutcome:
    """Fallback: deterministically pick Top-5 prioritizing Ch A then Signal Scorer density."""
    ordered = sorted(
        items,
        key=lambda item: (
            0 if item.source == "yasa" else (1 if item.source == "signal_scorer" else 2),
            -item.bonus,
            item.file_path,
            item.line_start,
            item.source_id,
        ),
    )

    enqueued: list[HypothesisRecord] = []
    unselected: list[UnselectedSignal] = list(cutoff_unselected)
    seen_dirs: set[str] = set()

    for item in ordered:
        if len(enqueued) >= MAX_INITIAL_HYPOTHESES:
            unselected.append(
                UnselectedSignal(
                    source=item.source,
                    file_path=item.file_path,
                    line_start=item.line_start,
                    vuln_class=item.vuln_class[:64],
                    reason="BELOW_PREFILTER_CUTOFF",
                )
            )
            continue

        val_path, path_err, _ = validate_accessible_repo_path(
            item.file_path, store.accessible_files
        )
        if path_err is not None or val_path is None:
            unselected.append(
                UnselectedSignal(
                    source=item.source,
                    file_path=item.file_path,
                    line_start=item.line_start,
                    vuln_class=item.vuln_class[:64],
                    reason="LOW_RISK",
                )
            )
            continue

        origin: HypothesisOrigin = (
            "yasa"
            if item.source == "yasa"
            else ("sink_radar" if item.source == "sink_radar" else "agent_map")
        )
        tier: PlannerTier = "high" if item.source == "yasa" else "medium"
        pdir = _parent_dir(val_path)
        prio = compute_priority(
            tier,
            origin,
            signal_bonus=item.bonus,
            same_dir_has_open=(pdir in seen_dirs),
        )
        rec = store.add_initial_hypothesis(
            title=f"Investigate {item.vuln_class} in {val_path}"[:160],
            vuln_class=item.vuln_class[:64],
            origin=origin,
            planner_tier=tier,
            priority=prio,
            attacker_premise=f"Untrusted input may reach {val_path}:{item.line_start}",
            expected_failure=f"Missing validation or authorization leads to {item.vuln_class}",
            seed_files=[val_path],
            seed_anchors=[
                AnchorRef(
                    file_path=val_path,
                    line_start=item.line_start,
                    line_end=max(item.line_start, item.line_end),
                    symbol=item.symbol,
                )
            ],
            dedup_symbol=item.symbol,
        )
        if rec is None:
            unselected.append(
                UnselectedSignal(
                    source=item.source,
                    file_path=item.file_path,
                    line_start=item.line_start,
                    vuln_class=item.vuln_class[:64],
                    reason="LOW_RISK",
                )
            )
            continue
        if rec.status == "DROPPED_DEDUP":
            unselected.append(
                UnselectedSignal(
                    source=item.source,
                    file_path=item.file_path,
                    line_start=item.line_start,
                    vuln_class=item.vuln_class[:64],
                    reason="DUPLICATE",
                )
            )
            continue
        seen_dirs.add(pdir)
        enqueued.append(rec)

    for sig in unselected:
        store.add_unselected_signal(sig)
    return PlannerOutcome(
        enqueued=tuple(enqueued),
        unselected=tuple(unselected),
        used_fallback=True,
        fallback_reason=redact_log_text(reason)[:240],
        budget_tripped=budget_tripped,
    )


class HypothesisPlanner:
    """Single-call strong-tier planner fusing MAP + Ch A + Top-20 Ch B + Signal Scorer."""

    def __init__(self, gateway: TieredModelGateway | None = None) -> None:
        self.gateway = gateway

    def plan(
        self,
        *,
        store: CaseboardStore,
        archetype: Archetype,
        entry_surfaces: Sequence[EntrySurface],
        trust_boundaries: Sequence[TrustBoundary],
        findings: Sequence[NormalizedFinding],
        signals: Sequence[SignalCandidate],
        offline: bool = False,
        max_output_tokens: int | None = None,
        repo_fingerprint: str | None = None,
        rule_bundle_hash: str | None = None,
        include_entrypoints: bool = False,
    ) -> PlannerOutcome:
        """Produce <=5 prioritized depth=0 hypotheses and attribute all unselected signals."""
        items, cutoff_unselected = _build_planner_inputs(findings, signals)
        if not items:
            for sig in cutoff_unselected:
                store.add_unselected_signal(sig)
            return PlannerOutcome(enqueued=(), unselected=tuple(cutoff_unselected))

        if offline or self.gateway is None or not self.gateway.routes_for_tier("strong"):
            reason = "OFFLINE_MODE" if offline else "NO_STRONG_ENDPOINT"
            return _deterministic_fallback_plan(store, items, cutoff_unselected, reason=reason)

        prompt_payload = {
            "repo_archetype": archetype,
            "entry_surfaces": [
                {"file": e.file_path, "line": e.line_start, "kind": e.kind}
                for e in entry_surfaces[:15]
            ],
            "trust_boundaries": [
                {"name": tb.name, "source": tb.untrusted_source, "sink": tb.privileged_sink}
                for tb in trust_boundaries[:10]
            ],
            "signals": [
                {
                    "source_id": item.source_id,
                    "source": item.source,
                    "file": item.file_path,
                    "line": item.line_start,
                    "vuln_class": item.vuln_class,
                    "symbol": item.symbol,
                    "bonus": item.bonus,
                    "summary": item.summary,
                }
                for item in items
            ],
        }
        prompt = (
            "You are the defensive HypothesisPlanner for `yasasa`.\n"
            f"Select at most {MAX_INITIAL_HYPOTHESES} highest-value security hypotheses "
            "to investigate next (assign discrete planner_tier: critical|high|medium).\n"
            "Do NOT assign numeric priorities; the kernel computes priority deterministically.\n"
            "Never drop all `yasa` or `sink_radar` subprocess/exec/spawn/command/path leads "
            "in favor of speculative `agent_map` expressions, especially for "
            "`library_protocol` repositories.\n"
            "Attribute every unselected signal in `unselected` with reason "
            "MERGED, LOW_RISK, or DUPLICATE.\n"
            "Never generate exploits or payloads.\n\n"
            f"Input JSON:\n```json\n"
            f"{json.dumps(prompt_payload, ensure_ascii=False, indent=2)}\n```\n"
            "Respond strictly matching the HypothesisPlanResponse JSON schema."
        )

        # RedactionError propagates Fail-Closed — never caught here!
        cache_key, primary_model = build_hypothesis_plan_cache_key(
            self.gateway,
            repo_fingerprint=repo_fingerprint,
            rule_bundle_hash=rule_bundle_hash,
            prompt=prompt,
            max_output_tokens=max_output_tokens,
            include_entrypoints=include_entrypoints,
        )
        if cache_key is not None and primary_model is not None:
            cached = self.gateway.cache.get(
                cache_key, CachedHypothesisPlan, primary_model, stage="OTHER"
            )
            if cached is not None:
                cached_plan = cached.data.plan
                has_invalid_seed = any(
                    validate_accessible_repo_path(d.seed_file, store.accessible_files)[1]
                    is not None
                    for d in cached_plan.hypotheses[:MAX_INITIAL_HYPOTHESES]
                )
                if has_invalid_seed or contains_unredacted_credential(
                    cached.data.model_dump_json()
                ):
                    self.gateway.cache.exclude("OTHER")
                    return _deterministic_fallback_plan(
                        store,
                        items,
                        cutoff_unselected,
                        reason="CACHE_REVERIFY_FAILED",
                    )
                return self._apply_plan_response(
                    store,
                    items,
                    cutoff_unselected,
                    cached_plan,
                    cache_hit=True,
                )

        try:
            resp = self.gateway.call_structured(
                "strong",
                prompt,
                HypothesisPlanResponse,
                cache_context=None,
                max_output_tokens=max_output_tokens,
                temperature=0.0,
                store_in_cache=False,
            )
        except RedactionError:
            raise
        except BudgetExceededError as exc:
            self.gateway.cache.exclude("OTHER")
            return _deterministic_fallback_plan(
                store,
                items,
                cutoff_unselected,
                reason=f"PLANNER_BUDGET_EXCEEDED: {exc}",
                budget_tripped=True,
            )
        except (ModelGatewayError, SchemaValidationFailedError, ValidationError, ValueError) as exc:
            self.gateway.cache.exclude("OTHER")
            return _deterministic_fallback_plan(
                store,
                items,
                cutoff_unselected,
                reason=f"PLANNER_FAILED: {exc}",
            )

        plan_data = resp.data
        effective_plan = plan_data
        used_mixed = bool(getattr(resp, "mixed_model", False))
        has_invalid_seed = any(
            validate_accessible_repo_path(d.seed_file, store.accessible_files)[1] is not None
            for d in plan_data.hypotheses[:MAX_INITIAL_HYPOTHESES]
        )
        if (
            cache_key is not None
            and not resp.used_fallback
            and not used_mixed
            and not has_invalid_seed
        ):
            try:
                cached_obj = CachedHypothesisPlan(plan=plan_data)
                raw_json = json.dumps(
                    cached_obj.model_dump(mode="json"),
                    ensure_ascii=False,
                    sort_keys=True,
                )
                clean_json = self.gateway.redact_json_text(raw_json)
                if contains_unredacted_credential(clean_json):
                    raise RedactionError("Unredacted credential detected in hypothesis plan cache")
                validated_obj = CachedHypothesisPlan.model_validate_json(clean_json, strict=True)
                effective_plan = validated_obj.plan
                self.gateway.cache.store_validated(
                    cache_key,
                    validated_obj.model_dump_json(),
                    Usage(
                        resp.prompt_tokens,
                        resp.completion_tokens,
                        resp.total_tokens,
                        resp.usage_estimated,
                    ),
                    stage="OTHER",
                )
            except RedactionError:
                raise
            except (ValidationError, ValueError) as error:
                if isinstance(error, ValidationError):
                    self.gateway.cache.invalid_write("OTHER", error)
                else:
                    self.gateway.cache.exclude("OTHER")
        else:
            self.gateway.cache.exclude("OTHER")

        return self._apply_plan_response(
            store,
            items,
            cutoff_unselected,
            effective_plan,
            cache_hit=False,
        )

    @staticmethod
    def _apply_plan_response(
        store: CaseboardStore,
        items: Sequence[_InputSignalItem],
        cutoff_unselected: Sequence[UnselectedSignal],
        plan_data: HypothesisPlanResponse,
        *,
        cache_hit: bool,
    ) -> PlannerOutcome:
        local_cutoff = list(cutoff_unselected)
        items_by_id = {item.source_id: item for item in items}
        signal_bonus_by_file: dict[str, int] = {}
        for item in items:
            signal_bonus_by_file[item.file_path] = max(
                signal_bonus_by_file.get(item.file_path, 0), item.bonus
            )

        @dataclass(frozen=True, slots=True)
        class _SelectedDraft:
            orig_idx: int | None
            title: str
            vuln_class: str
            origin: HypothesisOrigin
            planner_tier: PlannerTier
            priority: int
            attacker_premise: str
            expected_failure: str
            seed_file: str
            line_start: int
            line_end: int
            target_symbol: str | None
            source_ids: tuple[str, ...]

        enqueued_by_idx: dict[int, HypothesisRecord] = {}
        enqueued: list[HypothesisRecord] = []
        accounted_ids: set[str] = set()
        seen_dirs: set[str] = set()
        selected_drafts: list[_SelectedDraft] = []
        bumped_unselected: list[UnselectedSignal] = []

        for idx, draft in enumerate(plan_data.hypotheses[:MAX_INITIAL_HYPOTHESES]):
            seed_file, path_err_code, _path_err_msg = validate_accessible_repo_path(
                draft.seed_file, store.accessible_files
            )
            if path_err_code is not None or seed_file is None:
                for sid in draft.source_ids:
                    if sid in items_by_id and sid not in accounted_ids:
                        accounted_ids.add(sid)
                        item = items_by_id[sid]
                        local_cutoff.append(
                            UnselectedSignal(
                                source=item.source,
                                file_path=item.file_path,
                                line_start=item.line_start,
                                vuln_class=item.vuln_class[:64],
                                reason="LOW_RISK",
                            )
                        )
                continue
            bonus = 0
            matched_sources: set[Literal["yasa", "sink_radar", "signal_scorer"]] = set()
            matched_sids: list[str] = []
            for sid in draft.source_ids:
                if sid in items_by_id:
                    matched_item = items_by_id[sid]
                    bonus = max(bonus, matched_item.bonus)
                    matched_sources.add(matched_item.source)
                    matched_sids.append(sid)
                    accounted_ids.add(sid)
            if not matched_sources:
                norm_draft_vc = normalize_vuln_class(draft.vuln_class)
                for cand_item in items:
                    if (
                        cand_item.file_path == seed_file
                        and normalize_vuln_class(cand_item.vuln_class) == norm_draft_vc
                    ):
                        matched_sources.add(cand_item.source)
                        bonus = max(bonus, cand_item.bonus)
                        if cand_item.source_id not in accounted_ids:
                            matched_sids.append(cand_item.source_id)
                            accounted_ids.add(cand_item.source_id)
            # Enforce origin strictly from actual matched signal source(s)
            if "yasa" in matched_sources:
                verified_origin: HypothesisOrigin = "yasa"
            elif "sink_radar" in matched_sources:
                verified_origin = "sink_radar"
            else:
                verified_origin = "agent_map"
            if bonus == 0:
                bonus = signal_bonus_by_file.get(seed_file, 0)
            pdir = _parent_dir(seed_file)
            prio = compute_priority(
                draft.planner_tier,
                verified_origin,
                signal_bonus=bonus,
                same_dir_has_open=(pdir in seen_dirs),
            )
            seen_dirs.add(pdir)
            selected_drafts.append(
                _SelectedDraft(
                    orig_idx=idx,
                    title=draft.title,
                    vuln_class=draft.vuln_class,
                    origin=verified_origin,
                    planner_tier=draft.planner_tier,
                    priority=prio,
                    attacker_premise=draft.attacker_premise,
                    expected_failure=draft.expected_failure,
                    seed_file=seed_file,
                    line_start=draft.line_start,
                    line_end=max(draft.line_start, draft.line_end),
                    target_symbol=draft.target_symbol,
                    source_ids=tuple(matched_sids),
                )
            )

        # Deterministic origin floor: reserve up to INSTRUMENTED_ORIGIN_FLOOR slots (within
        # K_init <= MAX_INITIAL_HYPOTHESES) for top unselected yasa / sink_radar leads.
        candidate_instrumented = [
            item
            for item in items
            if item.source in _INSTRUMENTED_SOURCES and item.source_id not in accounted_ids
        ]
        selected_instrumented_count = sum(
            1 for d in selected_drafts if d.origin in _INSTRUMENTED_SOURCES
        )
        available_total_instrumented = selected_instrumented_count + len(candidate_instrumented)
        target_floor = min(INSTRUMENTED_ORIGIN_FLOOR, available_total_instrumented)
        needed = max(0, target_floor - selected_instrumented_count)

        if needed > 0 and candidate_instrumented:
            candidate_instrumented.sort(
                key=lambda item: (
                    0 if item.source == "yasa" else 1,
                    _instrumented_danger_rank(item.vuln_class),
                    -item.bonus,
                    item.file_path,
                    item.line_start,
                    item.source_id,
                )
            )
            promoted_dirs = {_parent_dir(d.seed_file) for d in selected_drafts}
            promoted_count = 0
            for item in candidate_instrumented:
                if promoted_count >= needed:
                    break
                val_path, path_err, _ = validate_accessible_repo_path(
                    item.file_path, store.accessible_files
                )
                if path_err is not None or val_path is None:
                    continue
                if len(selected_drafts) >= MAX_INITIAL_HYPOTHESES:
                    # Drop the lowest-priority agent_map draft (tie-break: later LLM index)
                    removable_indices = [
                        i for i, d in enumerate(selected_drafts) if d.origin == "agent_map"
                    ]
                    if not removable_indices:
                        break
                    drop_i = min(
                        removable_indices,
                        key=lambda i: (
                            selected_drafts[i].priority,
                            -(selected_drafts[i].orig_idx or 0),
                        ),
                    )
                    dropped_draft = selected_drafts.pop(drop_i)
                    bumped_unselected.append(
                        UnselectedSignal(
                            source="signal_scorer",
                            file_path=dropped_draft.seed_file,
                            line_start=dropped_draft.line_start,
                            vuln_class=dropped_draft.vuln_class[:64],
                            reason="BELOW_PREFILTER_CUTOFF",
                        )
                    )
                promoted_origin: HypothesisOrigin = (
                    "yasa" if item.source == "yasa" else "sink_radar"
                )
                pdir = _parent_dir(val_path)
                prio = compute_priority(
                    "high",
                    promoted_origin,
                    signal_bonus=item.bonus,
                    same_dir_has_open=(pdir in promoted_dirs),
                )
                promoted_dirs.add(pdir)
                accounted_ids.add(item.source_id)
                selected_drafts.append(
                    _SelectedDraft(
                        orig_idx=None,
                        title=f"Investigate {item.vuln_class} in {val_path}"[:160],
                        vuln_class=item.vuln_class[:64],
                        origin=promoted_origin,
                        planner_tier="high",
                        priority=prio,
                        attacker_premise=(
                            f"Untrusted input may reach {val_path}:{item.line_start}"
                        ),
                        expected_failure=(
                            f"Missing validation or authorization leads to {item.vuln_class}"
                        ),
                        seed_file=val_path,
                        line_start=item.line_start,
                        line_end=max(item.line_start, item.line_end),
                        target_symbol=item.symbol,
                        source_ids=(item.source_id,),
                    )
                )
                promoted_count += 1

        for sd in selected_drafts[:MAX_INITIAL_HYPOTHESES]:
            rec = store.add_initial_hypothesis(
                title=sd.title,
                vuln_class=sd.vuln_class,
                origin=sd.origin,
                planner_tier=sd.planner_tier,
                priority=sd.priority,
                attacker_premise=sd.attacker_premise,
                expected_failure=sd.expected_failure,
                seed_files=[sd.seed_file],
                seed_anchors=[
                    AnchorRef(
                        file_path=sd.seed_file,
                        line_start=sd.line_start,
                        line_end=sd.line_end,
                        symbol=sd.target_symbol,
                    )
                ],
                dedup_symbol=sd.target_symbol,
            )
            if rec is not None:
                if sd.orig_idx is not None:
                    enqueued_by_idx[sd.orig_idx] = rec
                if rec.status == "OPEN":
                    enqueued.append(rec)

        def _resolve_merged_target(item: _InputSignalItem) -> str | None:
            norm_vc = normalize_vuln_class(item.vuln_class)
            for rec in enqueued:
                if (
                    item.file_path in rec.seed_files
                    and normalize_vuln_class(rec.vuln_class) == norm_vc
                ):
                    return rec.id
            for rec in enqueued:
                if item.file_path in rec.seed_files:
                    anchor = rec.seed_anchors[0]
                    if abs(anchor.line_start - item.line_start) <= 20:
                        return rec.id
            return None

        unselected: list[UnselectedSignal] = [*local_cutoff, *bumped_unselected]
        for attr in plan_data.unselected:
            item = items_by_id.get(attr.source_id)
            if item is None or attr.source_id in accounted_ids:
                continue
            accounted_ids.add(attr.source_id)
            eff_reason: UnselectedReason = attr.reason
            merged_id: str | None = None
            if eff_reason == "MERGED":
                if attr.merged_into_index is not None:
                    target_rec = enqueued_by_idx.get(attr.merged_into_index)
                    if target_rec is not None and target_rec.status == "OPEN":
                        merged_id = target_rec.id
                if merged_id is None:
                    merged_id = _resolve_merged_target(item)
                if merged_id is None:
                    eff_reason = "LOW_RISK"
            unselected.append(
                UnselectedSignal(
                    source=item.source,
                    file_path=item.file_path,
                    line_start=item.line_start,
                    vuln_class=item.vuln_class[:64],
                    reason=eff_reason,
                    merged_into_hypothesis_id=merged_id,
                )
            )

        # Guarantee every input signal not explicitly selected or attributed is recorded!
        for item in items:
            if item.source_id in accounted_ids:
                continue
            matched_id = _resolve_merged_target(item)
            reason: UnselectedReason = "MERGED" if matched_id is not None else "LOW_RISK"
            unselected.append(
                UnselectedSignal(
                    source=item.source,
                    file_path=item.file_path,
                    line_start=item.line_start,
                    vuln_class=item.vuln_class[:64],
                    reason=reason,
                    merged_into_hypothesis_id=matched_id,
                )
            )

        for sig in unselected:
            store.add_unselected_signal(sig)

        return PlannerOutcome(
            enqueued=tuple(enqueued),
            unselected=tuple(unselected),
            used_fallback=False,
            cache_hit=cache_hit,
        )
