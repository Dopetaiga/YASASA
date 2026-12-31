"""In-memory Caseboard state machine with deterministic eviction and pivot guards."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass

from pydantic import ValidationError

from yasasa.security import RedactionError, Redactor

from .dedup import (
    DedupKey,
    compute_line_bucket,
    is_duplicate_key,
    normalize_dedup_file,
    normalize_dedup_symbol,
    validate_accessible_repo_path,
)
from .schemas import (
    MAX_ENTRY_SURFACES,
    MAX_GLOBAL_PIVOTS,
    MAX_HELPER_SUMMARY_CHARS,
    MAX_HYPOTHESES,
    MAX_PIVOTS_PER_PARENT,
    MAX_REVIEWED_HELPERS,
    MAX_TRUST_BOUNDARIES,
    MAX_VERDICT_SUMMARY_CHARS,
    AnchorRef,
    Archetype,
    BudgetProfile,
    CaseboardReport,
    EntrySurface,
    HelperNote,
    HelperVerdict,
    HypothesisOrigin,
    HypothesisRecord,
    HypothesisStatus,
    PlannerTier,
    TrustBoundary,
    UnselectedSignal,
    clamp_redacted_text,
)

_VALID_HELPER_VERDICTS: frozenset[str] = frozenset(
    {"safe_sanitizer", "unsafe_bypassable", "neutral", "unknown"}
)
_VALID_PLANNER_TIERS: frozenset[str] = frozenset({"critical", "high", "medium"})

_DROPPED_STATUSES: frozenset[HypothesisStatus] = frozenset(
    {"DROPPED_SINGLE_CAP", "DROPPED_GLOBAL_BUDGET", "DROPPED_DEDUP", "DROPPED_EARLY_STOP"}
)
_ACTIVE_DEDUP_STATUSES: frozenset[HypothesisStatus] = frozenset(
    {"OPEN", "IN_PROGRESS", "CONFIRMED", "NEEDS_REVIEW", "DISPROVED"}
)
_EVICTION_RANK: dict[HelperVerdict, int] = {
    "unknown": 0,
    "neutral": 0,
    "safe_sanitizer": 1,
    "unsafe_bypassable": 2,
}


def compute_hypothesis_id(
    *,
    dedup_file: str,
    dedup_symbol: str | None,
    dedup_line_bucket: int,
    vuln_class: str,
    parent_id: str | None = None,
    nonce: str = "",
) -> str:
    """Deterministic 16-char lowercase hex identifier for a hypothesis."""
    payload = "|".join(
        [
            normalize_dedup_file(dedup_file),
            normalize_dedup_symbol(dedup_symbol) or "",
            str(dedup_line_bucket),
            vuln_class.strip().lower(),
            parent_id or "",
            nonce,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def hypothesis_sort_key(record: HypothesisRecord) -> tuple[int, str, int, str]:
    """Sort descending by priority, breaking ties by (seed_files[0], line_start, id)."""
    return (
        -record.priority,
        record.seed_files[0],
        record.seed_anchors[0].line_start,
        record.id,
    )


@dataclass(frozen=True, slots=True)
class PivotProposalResult:
    accepted: bool
    status_code: str
    reason: str
    record: HypothesisRecord | None = None


@dataclass(frozen=True, slots=True)
class HelperNoteResult:
    accepted: bool
    status_code: str
    reason: str
    note: HelperNote | None = None


class CaseboardStore:
    """Bounded in-memory shared cognitive board for --audit-profile agent runs."""

    def __init__(
        self,
        *,
        run_id: str,
        budget_profile: BudgetProfile = "quota_a",
        accessible_files: Collection[str] | None = None,
        redact_text: Callable[[str], str] | None = None,
    ) -> None:
        self.run_id = run_id
        self.budget_profile: BudgetProfile = budget_profile
        self.accessible_files: frozenset[str] | None = (
            frozenset(normalize_dedup_file(p) for p in accessible_files)
            if accessible_files is not None
            else None
        )
        default_redactor = Redactor(())
        self._redact_text = redact_text or default_redactor.text

        self.repo_archetype: Archetype = "mixed"
        self.map_fallback_reason: str | None = None
        self.early_stopped: bool = False
        self.early_stop_reason: str | None = None
        self.entry_surfaces: list[EntrySurface] = []
        self.trust_boundaries: list[TrustBoundary] = []
        self.reviewed_helpers: list[HelperNote] = []
        self.hypotheses: list[HypothesisRecord] = []
        self.unselected_signals: list[UnselectedSignal] = []

        self._helper_seq: int = 0
        self._pivots_by_parent: dict[str, int] = {}
        self._global_pivots_accepted: int = 0

    @property
    def global_pivots_accepted(self) -> int:
        return self._global_pivots_accepted

    def pivots_for_parent(self, parent_id: str) -> int:
        return self._pivots_by_parent.get(parent_id, 0)

    def set_map_profile(
        self,
        *,
        archetype: Archetype,
        entry_surfaces: Sequence[EntrySurface] = (),
        trust_boundaries: Sequence[TrustBoundary] = (),
        fallback_reason: str | None = None,
    ) -> None:
        self.repo_archetype = archetype
        self.entry_surfaces = list(entry_surfaces[:MAX_ENTRY_SURFACES])
        self.trust_boundaries = list(trust_boundaries[:MAX_TRUST_BOUNDARIES])
        self.map_fallback_reason = (
            self._redact_text(fallback_reason)[:300] if fallback_reason else None
        )

    def _evict_helper_if_needed(self) -> None:
        while len(self.reviewed_helpers) >= MAX_REVIEWED_HELPERS:
            victim_idx = min(
                range(len(self.reviewed_helpers)),
                key=lambda idx: (
                    _EVICTION_RANK[self.reviewed_helpers[idx].verdict],
                    self.reviewed_helpers[idx].last_referenced_seq,
                    self.reviewed_helpers[idx].file_path,
                    self.reviewed_helpers[idx].symbol,
                ),
            )
            self.reviewed_helpers.pop(victim_idx)

    def record_helper_note(
        self,
        *,
        file_path: str,
        symbol: str,
        verdict: HelperVerdict,
        summary: str,
        line_start: int,
        line_end: int,
    ) -> HelperNoteResult:
        """Validate, redact (Fail-Closed on RedactionError), store, and evict deterministically."""
        norm_file, path_err_code, path_err_msg = validate_accessible_repo_path(
            file_path, self.accessible_files
        )
        if path_err_code is not None or norm_file is None:
            return HelperNoteResult(False, path_err_code or "INVALID_PATH", path_err_msg or "")
        if not isinstance(symbol, str):
            return HelperNoteResult(False, "INVALID_ARGUMENT", "symbol must be a string")
        clean_symbol = symbol.strip()
        if not clean_symbol or len(clean_symbol) > 128:
            return HelperNoteResult(False, "INVALID_ARGUMENT", "symbol must be 1..128 chars")
        if verdict not in _VALID_HELPER_VERDICTS:
            return HelperNoteResult(
                False,
                "INVALID_ARGUMENT",
                f"verdict must be one of {sorted(_VALID_HELPER_VERDICTS)}",
            )
        if type(line_start) is not int or type(line_end) is not int:
            return HelperNoteResult(
                False, "INVALID_ARGUMENT", "line_start and line_end must be integers"
            )
        if line_start < 1 or line_end < line_start:
            return HelperNoteResult(
                False, "INVALID_ARGUMENT", "Require 1 <= line_start <= line_end"
            )
        if (
            not isinstance(summary, str)
            or len(summary) > MAX_HELPER_SUMMARY_CHARS
            or not summary.strip()
        ):
            return HelperNoteResult(
                False,
                "INVALID_ARGUMENT",
                f"summary must be 1..{MAX_HELPER_SUMMARY_CHARS} chars",
            )

        # RedactionError MUST propagate Fail-Closed — never caught here!
        redacted_summary = clamp_redacted_text(
            self._redact_text(summary.strip()), MAX_HELPER_SUMMARY_CHARS
        )
        if not redacted_summary.strip():
            return HelperNoteResult(False, "INVALID_ARGUMENT", "summary empty after redaction")

        self._helper_seq += 1
        try:
            note = HelperNote(
                file_path=norm_file,
                symbol=clean_symbol,
                verdict=verdict,
                summary=redacted_summary,
                line_start=line_start,
                line_end=line_end,
                last_referenced_seq=self._helper_seq,
            )
        except ValidationError as exc:
            self._helper_seq -= 1
            return HelperNoteResult(False, "INVALID_ARGUMENT", str(exc)[:200])

        for idx, existing in enumerate(self.reviewed_helpers):
            if existing.file_path == norm_file and existing.symbol == clean_symbol:
                self.reviewed_helpers[idx] = note
                return HelperNoteResult(True, "OK", "Updated helper note", note=note)

        self._evict_helper_if_needed()
        self.reviewed_helpers.append(note)
        return HelperNoteResult(True, "OK", "Recorded helper note", note=note)

    def _find_duplicate(self, key: DedupKey) -> HypothesisRecord | None:
        for existing in self.hypotheses:
            if existing.status not in _ACTIVE_DEDUP_STATUSES:
                continue
            if is_duplicate_key(DedupKey.from_record(existing), key):
                return existing
        return None

    def _unique_id(self, base_params: dict[str, object]) -> str:
        existing_ids = {h.id for h in self.hypotheses}
        nonce = ""
        counter = 0
        while True:
            cand = compute_hypothesis_id(
                dedup_file=str(base_params["dedup_file"]),
                dedup_symbol=base_params["dedup_symbol"],  # type: ignore[arg-type]
                dedup_line_bucket=int(base_params["dedup_line_bucket"]),  # type: ignore[arg-type]
                vuln_class=str(base_params["vuln_class"]),
                parent_id=base_params["parent_id"],  # type: ignore[arg-type]
                nonce=nonce,
            )
            if cand not in existing_ids:
                return cand
            counter += 1
            nonce = str(counter)

    def add_initial_hypothesis(
        self,
        *,
        title: str,
        vuln_class: str,
        origin: HypothesisOrigin,
        planner_tier: PlannerTier,
        priority: int,
        attacker_premise: str,
        expected_failure: str,
        seed_files: Sequence[str],
        seed_anchors: Sequence[AnchorRef],
        dedup_symbol: str | None = None,
        hypothesis_id: str | None = None,
    ) -> HypothesisRecord | None:
        """Insert a depth=0 hypothesis, returning DROPPED_DEDUP record if duplicated."""
        if len(self.hypotheses) >= MAX_HYPOTHESES:
            return None
        if not seed_files or not seed_anchors:
            raise ValueError("Hypothesis requires non-empty seed_files and seed_anchors")
        norm_seeds: list[str] = []
        for raw_sf in seed_files:
            val_sf, err_code, err_msg = validate_accessible_repo_path(raw_sf, self.accessible_files)
            if err_code is not None or val_sf is None:
                raise ValueError(f"{err_code}: {err_msg}")
            norm_seeds.append(val_sf)
        validated_anchors: list[AnchorRef] = []
        for anchor in seed_anchors:
            val_af, err_code, err_msg = validate_accessible_repo_path(
                anchor.file_path, self.accessible_files
            )
            if err_code is not None or val_af is None:
                raise ValueError(f"{err_code}: {err_msg}")
            validated_anchors.append(anchor.model_copy(update={"file_path": val_af}))
        primary_anchor = validated_anchors[0]
        norm_file = primary_anchor.file_path
        norm_sym = normalize_dedup_symbol(
            dedup_symbol if dedup_symbol is not None else primary_anchor.symbol
        )
        bucket = compute_line_bucket(primary_anchor.line_start)
        cand_key = DedupKey.from_fields(
            file_path=norm_file,
            symbol=norm_sym,
            line_start=primary_anchor.line_start,
            line_end=primary_anchor.line_end,
            vuln_class=vuln_class,
        )
        existing_ids = {h.id for h in self.hypotheses}
        rec_id = (
            hypothesis_id
            if hypothesis_id and hypothesis_id not in existing_ids
            else self._unique_id(
                {
                    "dedup_file": norm_file,
                    "dedup_symbol": norm_sym,
                    "dedup_line_bucket": bucket,
                    "vuln_class": vuln_class,
                    "parent_id": None,
                }
            )
        )
        dup = self._find_duplicate(cand_key)
        status: HypothesisStatus = "DROPPED_DEDUP" if dup is not None else "OPEN"
        drop_reason = f"Duplicate of hypothesis {dup.id}" if dup is not None else None
        record = HypothesisRecord(
            id=rec_id,
            parent_id=None,
            depth=0,
            title=clamp_redacted_text(self._redact_text(title.strip()), 160),
            vuln_class=vuln_class.strip()[:64],
            origin=origin,
            planner_tier=planner_tier,
            priority=max(1, min(100, priority)),
            status=status,
            drop_reason=drop_reason,
            attacker_premise=clamp_redacted_text(self._redact_text(attacker_premise.strip()), 400),
            expected_failure=clamp_redacted_text(self._redact_text(expected_failure.strip()), 400),
            seed_files=norm_seeds,
            seed_anchors=validated_anchors,
            dedup_file=norm_file,
            dedup_symbol=norm_sym,
            dedup_line_bucket=bucket,
        )
        self.hypotheses.append(record)
        return record

    def propose_hypothesis(
        self,
        *,
        parent_id: str,
        title: str,
        vuln_class: str,
        planner_tier: PlannerTier,
        priority: int,
        attacker_premise: str,
        expected_failure: str,
        seed_file: str,
        line_start: int,
        line_end: int,
        target_symbol: str | None = None,
    ) -> PivotProposalResult:
        """Enforce pivot depth/count/access/dedup guards; never silently drop errors."""
        parent = self.get_hypothesis(parent_id)
        if parent is None:
            return PivotProposalResult(False, "NOT_FOUND", f"Unknown parent_id: {parent_id}")
        if parent.depth != 0:
            return PivotProposalResult(
                False,
                "MAX_DEPTH_EXCEEDED",
                "Only depth=0 hypotheses may propose pivot children (depth>=2 forbidden)",
            )
        if self._pivots_by_parent.get(parent_id, 0) >= MAX_PIVOTS_PER_PARENT:
            return PivotProposalResult(
                False,
                "PARENT_PIVOT_LIMIT",
                f"Parent {parent_id} already reached max {MAX_PIVOTS_PER_PARENT} pivots",
            )
        if self._global_pivots_accepted >= MAX_GLOBAL_PIVOTS:
            return PivotProposalResult(
                False,
                "GLOBAL_PIVOT_LIMIT",
                f"Global pivot limit ({MAX_GLOBAL_PIVOTS}) reached",
            )
        if len(self.hypotheses) >= MAX_HYPOTHESES:
            return PivotProposalResult(
                False,
                "CASEBOARD_FULL",
                f"Total hypothesis record cap ({MAX_HYPOTHESES}) reached",
            )

        norm_file, path_err_code, path_err_msg = validate_accessible_repo_path(
            seed_file, self.accessible_files
        )
        if path_err_code is not None or norm_file is None:
            return PivotProposalResult(False, path_err_code or "INVALID_PATH", path_err_msg or "")
        if type(line_start) is not int or type(line_end) is not int or line_start < 1:
            return PivotProposalResult(False, "INVALID_ARGUMENT", "Invalid line range")
        if line_end < line_start:
            return PivotProposalResult(False, "INVALID_ARGUMENT", "line_end must be >= line_start")
        if planner_tier not in _VALID_PLANNER_TIERS:
            return PivotProposalResult(
                False,
                "INVALID_ARGUMENT",
                f"planner_tier must be one of {sorted(_VALID_PLANNER_TIERS)}",
            )
        if not isinstance(title, str) or not title.strip():
            return PivotProposalResult(False, "INVALID_ARGUMENT", "title must be non-blank")
        if (
            not isinstance(vuln_class, str)
            or not vuln_class.strip()
            or len(vuln_class.strip()) > 64
        ):
            return PivotProposalResult(
                False, "INVALID_ARGUMENT", "vuln_class must be 1..64 non-blank chars"
            )
        if not isinstance(attacker_premise, str) or not attacker_premise.strip():
            return PivotProposalResult(
                False, "INVALID_ARGUMENT", "attacker_premise must be non-blank"
            )
        if not isinstance(expected_failure, str) or not expected_failure.strip():
            return PivotProposalResult(
                False, "INVALID_ARGUMENT", "expected_failure must be non-blank"
            )
        if target_symbol is not None and (
            not isinstance(target_symbol, str) or len(target_symbol.strip()) > 128
        ):
            return PivotProposalResult(
                False, "INVALID_ARGUMENT", "target_symbol must be a string <= 128 chars"
            )

        norm_sym = normalize_dedup_symbol(target_symbol)
        bucket = compute_line_bucket(line_start)
        cand_key = DedupKey.from_fields(
            file_path=norm_file,
            symbol=norm_sym,
            line_start=line_start,
            line_end=line_end,
            vuln_class=vuln_class,
        )
        rec_id = self._unique_id(
            {
                "dedup_file": norm_file,
                "dedup_symbol": norm_sym,
                "dedup_line_bucket": bucket,
                "vuln_class": vuln_class,
                "parent_id": parent_id,
            }
        )
        # RedactionError propagates Fail-Closed!
        red_title = clamp_redacted_text(self._redact_text(title.strip()), 160)
        red_premise = clamp_redacted_text(self._redact_text(attacker_premise.strip()), 400)
        red_expected = clamp_redacted_text(self._redact_text(expected_failure.strip()), 400)
        try:
            anchor = AnchorRef(
                file_path=norm_file, line_start=line_start, line_end=line_end, symbol=norm_sym
            )

            dup = self._find_duplicate(cand_key)
            if dup is not None:
                dropped = HypothesisRecord(
                    id=rec_id,
                    parent_id=parent_id,
                    depth=1,
                    title=red_title,
                    vuln_class=vuln_class.strip()[:64],
                    origin="pivot",
                    planner_tier=planner_tier,
                    priority=max(1, min(100, priority)),
                    status="DROPPED_DEDUP",
                    drop_reason=f"Duplicate of hypothesis {dup.id}",
                    attacker_premise=red_premise,
                    expected_failure=red_expected,
                    seed_files=[norm_file],
                    seed_anchors=[anchor],
                    dedup_file=norm_file,
                    dedup_symbol=norm_sym,
                    dedup_line_bucket=bucket,
                )
                self.hypotheses.append(dropped)
                return PivotProposalResult(
                    False,
                    "DROPPED_DEDUP",
                    f"Duplicate of existing hypothesis {dup.id}; recorded as DROPPED_DEDUP",
                    record=dropped,
                )

            record = HypothesisRecord(
                id=rec_id,
                parent_id=parent_id,
                depth=1,
                title=red_title,
                vuln_class=vuln_class.strip()[:64],
                origin="pivot",
                planner_tier=planner_tier,
                priority=max(1, min(100, priority)),
                status="OPEN",
                attacker_premise=red_premise,
                expected_failure=red_expected,
                seed_files=[norm_file],
                seed_anchors=[anchor],
                dedup_file=norm_file,
                dedup_symbol=norm_sym,
                dedup_line_bucket=bucket,
            )
        except RedactionError:
            raise
        except ValidationError as exc:
            return PivotProposalResult(False, "INVALID_ARGUMENT", str(exc)[:200])
        self.hypotheses.append(record)
        self._pivots_by_parent[parent_id] = self._pivots_by_parent.get(parent_id, 0) + 1
        self._global_pivots_accepted += 1
        return PivotProposalResult(True, "OK", f"Enqueued pivot hypothesis {rec_id}", record=record)

    def get_hypothesis(self, hypothesis_id: str) -> HypothesisRecord | None:
        for rec in self.hypotheses:
            if rec.id == hypothesis_id:
                return rec
        return None

    def _replace_hypothesis(self, updated: HypothesisRecord) -> HypothesisRecord:
        for idx, rec in enumerate(self.hypotheses):
            if rec.id == updated.id:
                self.hypotheses[idx] = updated
                return updated
        raise KeyError(f"Unknown hypothesis id: {updated.id}")

    def next_open_hypothesis(self) -> HypothesisRecord | None:
        open_items = [h for h in self.hypotheses if h.status == "OPEN"]
        if not open_items:
            return None
        open_items.sort(key=hypothesis_sort_key)
        return open_items[0]

    def open_count(self) -> int:
        return sum(1 for h in self.hypotheses if h.status == "OPEN")

    def active_open_dir_count(self, parent_dir: str) -> int:
        count = 0
        for h in self.hypotheses:
            if h.status not in {"OPEN", "IN_PROGRESS"}:
                continue
            seed_dir = h.seed_files[0].rsplit("/", 1)[0] if "/" in h.seed_files[0] else ""
            if seed_dir == parent_dir:
                count += 1
        return count

    def mark_in_progress(self, hypothesis_id: str) -> HypothesisRecord:
        rec = self.get_hypothesis(hypothesis_id)
        if rec is None:
            raise KeyError(f"Unknown hypothesis id: {hypothesis_id}")
        return self._replace_hypothesis(rec.model_copy(update={"status": "IN_PROGRESS"}))

    def update_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: HypothesisStatus,
        steps_used: int | None = None,
        tokens_used: int | None = None,
        llm_calls_used: int | None = None,
        drop_reason: str | None = None,
        verdict_summary: str | None = None,
        verified_citations: Sequence[AnchorRef] | None = None,
    ) -> HypothesisRecord:
        rec = self.get_hypothesis(hypothesis_id)
        if rec is None:
            raise KeyError(f"Unknown hypothesis id: {hypothesis_id}")
        updates: dict[str, object] = {"status": status}
        if steps_used is not None:
            updates["steps_used"] = max(0, steps_used)
        if tokens_used is not None:
            updates["tokens_used"] = max(0, tokens_used)
        if llm_calls_used is not None:
            updates["llm_calls_used"] = max(0, llm_calls_used)
        if drop_reason is not None:
            updates["drop_reason"] = self._redact_text(drop_reason)[:200]
        if verdict_summary is not None:
            updates["verdict_summary"] = clamp_redacted_text(
                self._redact_text(verdict_summary), MAX_VERDICT_SUMMARY_CHARS
            )
        if verified_citations is not None:
            updates["verified_citations"] = list(verified_citations)
        return self._replace_hypothesis(rec.model_copy(update=updates))

    def mark_remaining_global_budget_dropped(self, reason: str) -> int:
        dropped = 0
        for idx, rec in enumerate(self.hypotheses):
            if rec.status == "OPEN":
                self.hypotheses[idx] = rec.model_copy(
                    update={
                        "status": "DROPPED_GLOBAL_BUDGET",
                        "drop_reason": self._redact_text(reason)[:200],
                    }
                )
                dropped += 1
        return dropped

    def mark_remaining_early_stop_dropped(self, reason: str) -> int:
        redacted_reason = clamp_redacted_text(self._redact_text(reason), 200)
        dropped = 0
        for idx, rec in enumerate(self.hypotheses):
            if rec.status == "OPEN":
                self.hypotheses[idx] = rec.model_copy(
                    update={
                        "status": "DROPPED_EARLY_STOP",
                        "drop_reason": redacted_reason,
                    }
                )
                dropped += 1
        return dropped

    def add_unselected_signal(self, signal: UnselectedSignal) -> None:
        self.unselected_signals.append(signal)

    def mark_early_stopped(self, reason: str) -> None:
        self.early_stopped = True
        self.early_stop_reason = self._redact_text(reason)[:200]

    def to_report(self) -> CaseboardReport:
        return CaseboardReport(
            run_id=self.run_id,
            repo_archetype=self.repo_archetype,
            map_fallback_reason=self.map_fallback_reason,
            budget_profile=self.budget_profile,
            early_stopped=self.early_stopped,
            early_stop_reason=self.early_stop_reason,
            entry_surfaces=list(self.entry_surfaces[:MAX_ENTRY_SURFACES]),
            trust_boundaries=list(self.trust_boundaries[:MAX_TRUST_BOUNDARIES]),
            reviewed_helpers=list(self.reviewed_helpers[:MAX_REVIEWED_HELPERS]),
            hypotheses=list(self.hypotheses[:MAX_HYPOTHESES]),
            unselected_signals=list(self.unselected_signals),
        )
