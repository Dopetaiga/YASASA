"""Stage 5 hypothesis-driven Investigator over loop_v3 + 0-Token VERIFY."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from ..agent import (
    AgentLoopConfig,
    AgentToolObservation,
    AgentTraceStep,
    BoundedAgentLoop,
    VerifierResult,
)
from ..caseboard.digest import _neutralize_untrusted, digest_sha256, render_caseboard_digest
from ..caseboard.schemas import (
    MAX_GLOBAL_PIVOTS,
    MAX_HELPER_SUMMARY_CHARS,
    MAX_PIVOTS_PER_PARENT,
    MAX_VERDICT_SUMMARY_CHARS,
    AnchorRef,
    HypothesisRecord,
    PlannerTier,
)
from ..caseboard.store import CaseboardStore, hypothesis_sort_key
from ..gateway import CacheContext, TieredModelGateway
from ..models import (
    ChecklistItem,
    EvidenceCitation,
    ToolName,
    ToolTraceStep,
    json_sha256,
    parse_line_range_tuple,
)
from ..runtime_diagnostics import emit, scope
from ..tools import (
    FastCodeLocator,
    StagingFileSandbox,
    ToolDispatcher,
    get_openai_tool_schemas,
)
from .agent_critic import _ALL_AUDIT_TOOL_NAMES, _BASE_AUDIT_READONLY_TOOLS, build_critic_cache_key
from .hypothesis_planner import compute_priority
from .schemas import CriticCitationPayload
from .scoped_budget import ScopedBudgetExceededError, ScopedBudgetView
from .verifier import EvidenceVerifier, VerificationResult, check_verdict_substance

STATE_WRITE_TOOLS: frozenset[str] = frozenset({"record_helper_note", "propose_hypothesis"})
TERMINAL_HYPOTHESIS_TOOL = "submit_hypothesis_verdict"
INVESTIGATOR_MAX_STEPS = 10
INVESTIGATOR_PLAYBOOK_VERSION = "agent_investigator_v2"
HYPOTHESIS_CACHE_SCHEMA_VERSION: Literal["hypothesis_cache_v1"] = "hypothesis_cache_v1"
MAX_PIVOT_CONTEXT_CHARS = 900
MAX_SIBLING_QUEUE_HINTS = 8


class HypothesisVerdictSubmission(BaseModel):
    """Terminal tool payload for Stage 5 Investigator."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    status: Literal["CONFIRMED", "NEEDS_REVIEW", "DISPROVED"]
    confidence: float = Field(ge=0.0, le=1.0)
    verdict_summary: str = Field(min_length=1, max_length=MAX_VERDICT_SUMMARY_CHARS)
    remediation_suggestion: str = Field(min_length=1, max_length=600)
    evidence: list[CriticCitationPayload] = Field(default_factory=list)
    checklist: list[ChecklistItem] = Field(default_factory=list)

    @model_validator(mode="after")
    def _clean_whitespace(self) -> HypothesisVerdictSubmission:
        if not self.verdict_summary.strip():
            raise ValueError("verdict_summary must be non-blank")
        if not self.remediation_suggestion.strip():
            raise ValueError("remediation_suggestion must be non-blank")
        return self


class CachedHypothesisSession(BaseModel):
    """Strictly validated replayable investigator session (never replays board writes)."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    schema_version: Literal["hypothesis_cache_v1"] = HYPOTHESIS_CACHE_SCHEMA_VERSION
    submission: HypothesisVerdictSubmission
    frozen_trace: list[ToolTraceStep] = Field(default_factory=list)
    had_hallucination_rejection: bool = False


@dataclass(frozen=True, slots=True)
class HypothesisInvestigationResult:
    """In-memory outcome for one investigated hypothesis (carries audit mapping metadata)."""

    hypothesis_id: str
    status: Literal[
        "CONFIRMED",
        "NEEDS_REVIEW",
        "DISPROVED",
        "DROPPED_SINGLE_CAP",
        "DROPPED_GLOBAL_BUDGET",
    ]
    confidence: float | None = None
    verdict_summary: str | None = None
    remediation_suggestion: str | None = None
    model_used: str | None = None
    error_reason: str | None = None
    evidence: list[EvidenceCitation] = field(default_factory=list)
    checklist: list[ChecklistItem] = field(default_factory=list)
    verification_status: Literal["PASSED", "FAILED", "NOT_APPLICABLE"] = "NOT_APPLICABLE"
    hallucination_rejected: bool = False
    frozen_trace: list[ToolTraceStep] = field(default_factory=list)
    raw_trace: tuple[AgentTraceStep, ...] = ()
    steps_used: int = 0
    tokens_used: int = 0
    llm_calls_used: int = 0
    pivots_spawned: int = 0
    cache_key: str | None = None
    cache_hit: bool = False
    hollow_redacted_downgrade: bool = False
    global_budget_tripped: bool = False


def filter_trace_for_audit_report(steps: Sequence[AgentTraceStep]) -> list[ToolTraceStep]:
    """Strictly exclude state-write tools from frozen AuditReport 1.2 ToolTraceStep."""
    out: list[ToolTraceStep] = []
    for step in steps:
        if step.tool_name in STATE_WRITE_TOOLS:
            continue
        mapped_name = (
            "submit_verdict" if step.tool_name == TERMINAL_HYPOTHESIS_TOOL else step.tool_name
        )
        if mapped_name not in _ALL_AUDIT_TOOL_NAMES:
            continue
        out.append(
            ToolTraceStep(
                step_index=step.step_index,
                tool_name=cast(ToolName, mapped_name),
                target_path=step.target_path,
                line_range=parse_line_range_tuple(step.line_range),
                symbol=step.symbol,
                ok=step.ok,
                status_code=step.status_code,
                item_count=step.item_count,
                truncated=step.truncated,
                duplicate_suppressed=step.duplicate_suppressed,
                elapsed_ms=step.elapsed_ms,
            )
        )
    return out


def _record_helper_note_schema() -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": "record_helper_note",
            "description": (
                "Record a concise shared cognitive note about a repository helper or sanitizer "
                f"(summary <= {MAX_HELPER_SUMMARY_CHARS} chars, file must be accessible). "
                "Do NOT mix with `submit_hypothesis_verdict` in the same turn."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": ["file", "symbol", "verdict", "summary", "line_start", "line_end"],
                "properties": {
                    "file": {"type": "string", "minLength": 1, "maxLength": 260},
                    "symbol": {"type": "string", "minLength": 1, "maxLength": 128},
                    "verdict": {
                        "type": "string",
                        "enum": ["safe_sanitizer", "unsafe_bypassable", "neutral", "unknown"],
                    },
                    "summary": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_HELPER_SUMMARY_CHARS,
                    },
                    "line_start": {"type": "integer", "minimum": 1},
                    "line_end": {"type": "integer", "minimum": 1},
                },
            },
        },
    }


def _propose_hypothesis_schema() -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": "propose_hypothesis",
            "description": (
                "Propose a follow-up depth=1 pivot hypothesis (only allowed from depth=0 parents; "
                "max 2 per parent, max 3 globally). Do NOT mix with `submit_hypothesis_verdict`."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "title",
                    "vuln_class",
                    "planner_tier",
                    "attacker_premise",
                    "expected_failure",
                    "seed_file",
                    "line_start",
                    "line_end",
                ],
                "properties": {
                    "title": {"type": "string", "minLength": 1, "maxLength": 160},
                    "vuln_class": {"type": "string", "minLength": 1, "maxLength": 64},
                    "planner_tier": {"type": "string", "enum": ["critical", "high", "medium"]},
                    "attacker_premise": {"type": "string", "minLength": 1, "maxLength": 400},
                    "expected_failure": {"type": "string", "minLength": 1, "maxLength": 400},
                    "seed_file": {"type": "string", "minLength": 1, "maxLength": 260},
                    "line_start": {"type": "integer", "minimum": 1},
                    "line_end": {"type": "integer", "minimum": 1},
                    "target_symbol": {"type": ["string", "null"], "maxLength": 128},
                },
            },
        },
    }


def _submit_hypothesis_verdict_schema() -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": TERMINAL_HYPOTHESIS_TOOL,
            "description": (
                "Submit the final defensive verdict for the active hypothesis "
                f"(keep verdict_summary <= {MAX_VERDICT_SUMMARY_CHARS} chars). "
                "Must NOT be called in the same turn as read-only or state-write tools."
            ),
            "parameters": HypothesisVerdictSubmission.model_json_schema(),
        },
    }


def compute_hypothesis_hash(hypothesis: HypothesisRecord) -> str:
    return json_sha256(
        {
            "id": hypothesis.id,
            "title": hypothesis.title,
            "vuln_class": hypothesis.vuln_class,
            "origin": hypothesis.origin,
            "depth": hypothesis.depth,
            "attacker_premise": hypothesis.attacker_premise,
            "expected_failure": hypothesis.expected_failure,
            "seed_files": hypothesis.seed_files,
            "seed_anchors": [a.model_dump(mode="json") for a in hypothesis.seed_anchors],
            "dedup_file": hypothesis.dedup_file,
            "dedup_symbol": hypothesis.dedup_symbol,
            "dedup_line_bucket": hypothesis.dedup_line_bucket,
        }
    )


def verify_hypothesis_evidence(
    verifier: EvidenceVerifier,
    submission: HypothesisVerdictSubmission,
    *,
    sandbox: StagingFileSandbox,
    gateway: TieredModelGateway | None = None,
) -> VerificationResult:
    """Strictly 0-Token deterministic verification reusing verifier_v2 & fallback redaction."""
    raw_citations = [
        EvidenceCitation(
            file_path=item.file_path,
            start_line=item.start_line,
            end_line=item.end_line,
            symbol_or_quote=item.symbol_or_quote,
            reason=item.reason,
            verified=False,
        )
        for item in submission.evidence
    ]
    redact_text = (
        (lambda s: gateway.redact_text(s, track_stats=False)) if gateway is not None else None
    )
    redact_file_text = (
        (lambda s, fp: gateway.redact_text(s, file_path=fp, track_stats=False))
        if gateway is not None
        else None
    )
    return verifier.verify(
        raw_citations,
        root_dir=sandbox.staging_dir,
        allowed_files=sandbox.accessible_files,
        require_non_empty=(submission.status == "CONFIRMED"),
        redact_text=redact_text,
        redact_file_text=redact_file_text,
    )


def render_pivot_context(
    store: CaseboardStore,
    hypothesis: HypothesisRecord,
    *,
    parent_remaining: int,
    global_remaining: int,
    remaining_investigations: int | None,
    max_steps: int,
    redact_text: Callable[[str], str],
) -> str:
    """Render redacted, neutralized, <= 900-char pivot quota & sibling anchor block."""

    def _clean(value: str) -> str:
        return _neutralize_untrusted(redact_text(value))

    siblings = [
        h for h in store.hypotheses if h.id != hypothesis.id and h.status in {"OPEN", "IN_PROGRESS"}
    ]
    siblings.sort(key=hypothesis_sort_key)

    slots_label = (
        str(max(0, remaining_investigations)) if remaining_investigations is not None else "bounded"
    )
    lines: list[str] = [
        "## Pivot Quota & Queue Context (untrusted anchors)",
        (
            f"depth=0 | parent_remaining={parent_remaining} | "
            f"global_remaining={global_remaining} | "
            f"remaining_investigation_slots={slots_label}"
        ),
        (
            f"Call `propose_hypothesis` ONLY when step < {max_steps} and NEVER in the same turn "
            f"as `{TERMINAL_HYPOTHESIS_TOOL}`. Duplicates are rejected as DROPPED_DEDUP without "
            "spending quota."
        ),
        (
            "Triggers: (1) low-level exec/file/network/CLI wrappers (Popen/spawn/git argv/"
            "open/send_file/httpx.get) -> unqueued public API callers; (2) `unsafe_bypassable` "
            "shared helpers/sanitizers -> other risky callers; (3) unqueued high-risk sibling "
            "entrypoints (path traversal, arg injection). Skip docs/tests or same "
            "(file, line_bucket, vuln_class)."
        ),
    ]
    if siblings:
        lines.append("Queued sibling anchors (up to 8):")
        for sib in siblings[:MAX_SIBLING_QUEUE_HINTS]:
            anchor = sib.seed_anchors[0]
            candidate = (
                f"- {_clean(anchor.file_path)}:{anchor.line_start} | {_clean(sib.vuln_class)}"
            )
            projected = "\n".join([*lines, candidate])
            if len(projected) > MAX_PIVOT_CONTEXT_CHARS:
                break
            lines.append(candidate)

    rendered = "\n".join(lines)
    if len(rendered) > MAX_PIVOT_CONTEXT_CHARS:
        return rendered[:MAX_PIVOT_CONTEXT_CHARS]
    return rendered


def build_hypothesis_cache_key(
    gateway: TieredModelGateway,
    *,
    repo_fingerprint: str,
    rule_bundle_hash: str,
    hypothesis: HypothesisRecord,
    digest_text: str,
    initial_messages: list[dict[str, str]],
    tools_all: list[dict[str, Any]],
    max_steps: int,
    max_readonly_calls_per_turn: int,
    enable_fast_locator: bool,
    locator_max_steps: int,
    offline: bool,
    max_output_tokens: int | None,
    locator_max_output_tokens: int | None = None,
    include_entrypoints: bool = False,
) -> tuple[str | None, str | None]:
    """Compute cache key reusing shared build_critic_cache_key with explicit output limits."""
    locator_active = bool(
        enable_fast_locator and not offline and bool(gateway.routes_for_tier("fast"))
    )
    cache_ctx = CacheContext(
        repo_fingerprint=repo_fingerprint,
        rule_bundle_hash=rule_bundle_hash,
        finding_id=hypothesis.id,
        stage="CRITIC_AGENT",
        playbook_hash=hashlib.sha256(INVESTIGATOR_PLAYBOOK_VERSION.encode("utf-8")).hexdigest(),
        schema_version=HYPOTHESIS_CACHE_SCHEMA_VERSION,
    )
    extra_parts: dict[str, Any] = {
        "caseboard_digest_hash": digest_sha256(digest_text),
        "hypothesis_hash": compute_hypothesis_hash(hypothesis),
    }
    if include_entrypoints:
        extra_parts["include_entrypoints"] = True
    return build_critic_cache_key(
        gateway,
        cache_ctx,
        initial_messages,
        tools_all,
        max_steps=max_steps,
        max_readonly_calls_per_turn=max_readonly_calls_per_turn,
        enable_fast_locator=enable_fast_locator,
        locator_max_steps=locator_max_steps,
        locator_active=locator_active,
        max_output_tokens=max_output_tokens,
        locator_max_output_tokens=locator_max_output_tokens,
        extra_cache_parts=extra_parts,
    )


class HypothesisInvestigator:
    """Bounded hypothesis-driven investigator reusing immutable loop_v3."""

    def __init__(
        self,
        gateway: TieredModelGateway,
        verifier: EvidenceVerifier,
        *,
        max_steps: int = INVESTIGATOR_MAX_STEPS,
        max_readonly_calls_per_turn: int = 8,
        enable_fast_locator: bool = False,
        locator_max_steps: int = 4,
        offline: bool = False,
        max_output_tokens: int | None = None,
        locator_max_output_tokens: int | None = None,
        include_entrypoints: bool = False,
    ) -> None:
        self.gateway = gateway
        self.verifier = verifier
        self.max_steps = max_steps
        self.max_readonly_calls_per_turn = max_readonly_calls_per_turn
        self.enable_fast_locator = enable_fast_locator
        self.locator_max_steps = locator_max_steps
        self.offline = offline
        self.max_output_tokens = max_output_tokens
        self.locator_max_output_tokens = locator_max_output_tokens
        self.include_entrypoints = include_entrypoints

    def _locator_active(self) -> bool:
        return bool(
            self.enable_fast_locator
            and not self.offline
            and bool(self.gateway.routes_for_tier("fast"))
        )

    @scope("session")
    def investigate(
        self,
        *,
        store: CaseboardStore,
        hypothesis: HypothesisRecord,
        sandbox: StagingFileSandbox,
        repo_fingerprint: str,
        rule_bundle_hash: str,
        hyp_budget: ScopedBudgetView,
        investigate_budget: ScopedBudgetView | None = None,
        remaining_investigations: int | None = None,
    ) -> HypothesisInvestigationResult:
        """Investigate one hypothesis under scoped dual-dimension budget isolation."""
        started_ns = time.monotonic_ns()
        verify_ms_val = 0
        readonly_ms_val = 0
        llm_ms_val = 0

        def _finish(
            result: HypothesisInvestigationResult, term_reason: str | None
        ) -> HypothesisInvestigationResult:
            diag_status = {
                "CONFIRMED": "HIGH_CONFIDENCE",
                "DISPROVED": "FALSE_POSITIVE",
                "NEEDS_REVIEW": "NEEDS_REVIEW_UNVERIFIED",
                "DROPPED_SINGLE_CAP": "BUDGET_SKIPPED",
                "DROPPED_GLOBAL_BUDGET": "BUDGET_SKIPPED",
            }[result.status]
            total_ms = (time.monotonic_ns() - started_ns) // 1_000_000
            eff_llm_ms = (
                llm_ms_val if llm_ms_val > 0 else max(0, total_ms - verify_ms_val - readonly_ms_val)
            )
            emit(
                "sessions",
                finding_id=hypothesis.id,
                cache_hit=result.cache_hit,
                terminated_reason=term_reason,
                attempted_turns=result.steps_used,
                verifier_rejected_once=(True if result.hallucination_rejected else None),
                hallucination_rejected=result.hallucination_rejected,
                status=diag_status,
                verification_status=result.verification_status,
                llm_ms=eff_llm_ms,
                readonly_ms=readonly_ms_val,
                verifier_ms=verify_ms_val,
            )
            return result

        digest_text = render_caseboard_digest(
            store,
            current_hypothesis=hypothesis,
            redact_text=lambda s: self.gateway.redact_text(s, track_stats=False),
        )
        parent_remaining = max(0, MAX_PIVOTS_PER_PARENT - store.pivots_for_parent(hypothesis.id))
        global_remaining = max(0, MAX_GLOBAL_PIVOTS - store.global_pivots_accepted)
        can_propose_pivot = hypothesis.depth == 0 and parent_remaining > 0 and global_remaining > 0

        locator_active = self._locator_active()
        det_tools = get_openai_tool_schemas(
            include_readonly=True, include_locator=locator_active, include_submit=False
        )
        helper_tool = _record_helper_note_schema()
        submit_tool = _submit_hypothesis_verdict_schema()

        tools_all: list[dict[str, Any]] = [*det_tools, helper_tool]
        if can_propose_pivot:
            tools_all.append(_propose_hypothesis_schema())
        tools_all.append(submit_tool)
        tools_terminal_only = (submit_tool,)

        hyp_summary = {
            "id": hypothesis.id,
            "depth": hypothesis.depth,
            "origin": hypothesis.origin,
            "title": hypothesis.title,
            "vuln_class": hypothesis.vuln_class,
            "planner_tier": hypothesis.planner_tier,
            "attacker_premise": hypothesis.attacker_premise,
            "expected_failure": hypothesis.expected_failure,
            "seed_files": hypothesis.seed_files,
            "seed_anchors": [a.model_dump(mode="json") for a in hypothesis.seed_anchors],
        }
        if can_propose_pivot:
            pivot_block = (
                render_pivot_context(
                    store,
                    hypothesis,
                    parent_remaining=parent_remaining,
                    global_remaining=global_remaining,
                    remaining_investigations=remaining_investigations,
                    max_steps=self.max_steps,
                    redact_text=lambda s: self.gateway.redact_text(s, track_stats=False),
                )
                + "\n\n"
            )
            state_write_line = (
                "You may call `record_helper_note` to share verified helper verdicts and "
                "`propose_hypothesis` (depth=0 only) to pivot to a distinct depth=1 clue.\n"
            )
        else:
            pivot_block = ""
            state_write_line = (
                "You may call `record_helper_note` to share verified helper verdicts.\n"
            )

        prompt = (
            "You are a defensive static-analysis security investigator (`yasasa` agent mode).\n"
            "Evaluate the following hypothesis objectively using read-only code inspection "
            "(do NOT assume it is a false positive by default, and NEVER generate exploits).\n"
            f"{state_write_line}"
            f"NEVER mix state-write tools with `{TERMINAL_HYPOTHESIS_TOOL}` in the same turn.\n"
            f"Omit `L0001:` prefixes in `evidence[].symbol_or_quote`.\n"
            "Quote verbatim contiguous source lines ONLY — NEVER insert `...` ellipsis "
            "inside `evidence[].symbol_or_quote`.\n"
            f"Keep `verdict_summary` <= {MAX_VERDICT_SUMMARY_CHARS} chars.\n"
            "For argv-array / `shell=False` invocations of external CLI binaries "
            "(such as `git`, `tar`, `ssh`, `curl`, `rsync`, `hg`), absence of `shell: true` "
            "does NOT disprove CWE-88 argument/option injection. If caller-controlled values "
            "can reach the argument list without an explicit end-of-options `--` separator, "
            "strict option allowlist, or leading-`-` rejection, do NOT mark `DISPROVED` solely "
            "because no shell is invoked — classify at least `NEEDS_REVIEW` (or `CONFIRMED` "
            "when reachable from a public entrypoint without option sanitization).\n\n"
            f"{pivot_block}"
            f"## Shared Caseboard Context\n{digest_text}\n\n"
            f"## Active Hypothesis\n```json\n"
            f"{json.dumps(hyp_summary, ensure_ascii=False, indent=2)}\n```\n"
        )
        initial_messages = [{"role": "user", "content": prompt}]

        cache_key, primary_model = build_hypothesis_cache_key(
            self.gateway,
            repo_fingerprint=repo_fingerprint,
            rule_bundle_hash=rule_bundle_hash,
            hypothesis=hypothesis,
            digest_text=digest_text,
            initial_messages=initial_messages,
            tools_all=tools_all,
            max_steps=self.max_steps,
            max_readonly_calls_per_turn=self.max_readonly_calls_per_turn,
            enable_fast_locator=self.enable_fast_locator,
            locator_max_steps=self.locator_max_steps,
            offline=self.offline,
            max_output_tokens=self.max_output_tokens,
            locator_max_output_tokens=self.locator_max_output_tokens,
            include_entrypoints=self.include_entrypoints,
        )
        if cache_key is not None and primary_model is not None:
            cached = self.gateway.cache.get(
                cache_key, CachedHypothesisSession, primary_model, stage="CRITIC"
            )
            if cached is not None:
                sub = cached.data.submission
                t_vf = time.monotonic_ns()
                ver_res = verify_hypothesis_evidence(
                    self.verifier, sub, sandbox=sandbox, gateway=self.gateway
                )
                mapped_status = "FALSE_POSITIVE" if sub.status == "DISPROVED" else "HIGH_CONFIDENCE"
                stub_failures = check_verdict_substance(
                    sub.verdict_summary,
                    sub.remediation_suggestion,
                    status=mapped_status,
                )
                verify_ms_val += (time.monotonic_ns() - t_vf) // 1_000_000
                had_rej = bool(
                    cached.data.had_hallucination_rejection or ver_res.hallucination_rejected
                )
                if ver_res.passed and not stub_failures:
                    return _finish(
                        HypothesisInvestigationResult(
                            hypothesis_id=hypothesis.id,
                            status=sub.status,
                            confidence=sub.confidence,
                            verdict_summary=sub.verdict_summary,
                            remediation_suggestion=sub.remediation_suggestion,
                            model_used=cached.model_used,
                            evidence=ver_res.citations,
                            checklist=sub.checklist,
                            verification_status="PASSED",
                            hallucination_rejected=had_rej,
                            frozen_trace=list(cached.data.frozen_trace),
                            steps_used=0,
                            tokens_used=0,
                            llm_calls_used=0,
                            pivots_spawned=0,
                            cache_key=cache_key,
                            cache_hit=True,
                        ),
                        None,
                    )
                self.gateway.cache.exclude("CRITIC")
                combined_err = (
                    "; ".join([*ver_res.failures, *stub_failures])[:200] or "CACHE_REVERIFY_FAILED"
                )
                return _finish(
                    HypothesisInvestigationResult(
                        hypothesis_id=hypothesis.id,
                        status="NEEDS_REVIEW",
                        confidence=sub.confidence,
                        verdict_summary=sub.verdict_summary,
                        remediation_suggestion=sub.remediation_suggestion,
                        model_used=cached.model_used,
                        error_reason=combined_err,
                        evidence=ver_res.citations,
                        checklist=sub.checklist,
                        verification_status="FAILED",
                        hallucination_rejected=had_rej,
                        frozen_trace=list(cached.data.frozen_trace),
                        steps_used=0,
                        tokens_used=0,
                        llm_calls_used=0,
                        pivots_spawned=0,
                        cache_key=cache_key,
                        cache_hit=True,
                        hollow_redacted_downgrade=ver_res.hollow_redacted,
                    ),
                    None,
                )

        dispatcher = ToolDispatcher(
            sandbox,
            redact_text=self.gateway.redact_text,
            redact_file_text=lambda s, fp: self.gateway.redact_text(s, file_path=fp),
            deduplicate=False,
        )
        fast_locator = (
            FastCodeLocator(
                self.gateway,
                sandbox,
                max_steps=self.locator_max_steps,
                max_output_tokens=self.locator_max_output_tokens,
                max_readonly_calls_per_turn=self.max_readonly_calls_per_turn,
            )
            if locator_active
            else None
        )
        locator_degraded_or_fallback = False

        active_state_tools = (
            STATE_WRITE_TOOLS if can_propose_pivot else frozenset({"record_helper_note"})
        )
        active_readonly_tools = (
            _BASE_AUDIT_READONLY_TOOLS
            | ({"locate_code_context"} if locator_active else set())
            | active_state_tools
        )

        loop_cfg = AgentLoopConfig(
            tier="strong",
            max_steps=self.max_steps,
            max_output_tokens=self.max_output_tokens,
            readonly_tool_names=frozenset(active_readonly_tools),
            terminal_tool_name=TERMINAL_HYPOTHESIS_TOOL,
            terminal_schema=HypothesisVerdictSubmission,
            tools_all=tuple(tools_all),
            tools_terminal_only=tools_terminal_only,
            temperature=0.0,
            final_step_tool_choice={
                "type": "function",
                "function": {"name": TERMINAL_HYPOTHESIS_TOOL},
            },
            final_step_prompt_hint=(
                f"This is the final step. Call `{TERMINAL_HYPOTHESIS_TOOL}` now with your "
                f"substantive defensive conclusion (verdict_summary <= {MAX_VERDICT_SUMMARY_CHARS} "
                "chars) and verbatim contiguous citations (omit L0001: prefixes and never use "
                "`...` ellipsis)."
            ),
            max_verifier_repairs=1,
            max_readonly_calls_per_turn=self.max_readonly_calls_per_turn,
            untracked_diagnostic_tools=STATE_WRITE_TOOLS,
        )
        loop = BoundedAgentLoop(self.gateway, loop_cfg)

        pivots_spawned = 0
        citation_rejected_once = False

        def _handle_readonly(
            step_index: int,
            call_id: str,
            tool_name: str,
            args_dict: dict[str, Any],
        ) -> AgentToolObservation:
            nonlocal pivots_spawned, locator_degraded_or_fallback
            t_start = time.monotonic_ns()
            if tool_name == "record_helper_note":
                raw_file = args_dict.get("file", "")
                raw_symbol = args_dict.get("symbol", "")
                raw_summary = args_dict.get("summary", "")
                raw_verdict = args_dict.get("verdict", "unknown")
                res = store.record_helper_note(
                    file_path=raw_file if isinstance(raw_file, str) else "",
                    symbol=raw_symbol if isinstance(raw_symbol, str) else "",
                    verdict=raw_verdict,
                    summary=raw_summary if isinstance(raw_summary, str) else "",
                    line_start=args_dict.get("line_start", 0),
                    line_end=args_dict.get("line_end", 0),
                )
                payload = {
                    "ok": res.accepted,
                    "status_code": res.status_code,
                    "reason": res.reason,
                }
                return AgentToolObservation(
                    observation_json=json.dumps(payload, ensure_ascii=False),
                    trace_step=AgentTraceStep(
                        step_index=step_index,
                        tool_name="record_helper_note",
                        target_path=(
                            raw_file[:260] if isinstance(raw_file, str) and raw_file else None
                        ),
                        symbol=(
                            raw_symbol[:128] if isinstance(raw_symbol, str) and raw_symbol else None
                        ),
                        ok=res.accepted,
                        status_code=res.status_code,
                        item_count=1 if res.accepted else 0,
                        elapsed_ms=(time.monotonic_ns() - t_start) // 1_000_000,
                    ),
                )

            if tool_name == "propose_hypothesis":
                raw_seed = args_dict.get("seed_file", "")
                seed_file = raw_seed if isinstance(raw_seed, str) else ""
                parent_dir = seed_file.rsplit("/", 1)[0] if "/" in seed_file else ""
                raw_tier = args_dict.get("planner_tier", "medium")
                tier_for_prio: PlannerTier = (
                    raw_tier if raw_tier in {"critical", "high", "medium"} else "medium"
                )
                prio = compute_priority(
                    tier_for_prio,
                    "pivot",
                    signal_bonus=8,
                    same_dir_has_open=(store.active_open_dir_count(parent_dir) > 0),
                )
                res = store.propose_hypothesis(
                    parent_id=hypothesis.id,
                    title=args_dict.get("title", ""),
                    vuln_class=args_dict.get("vuln_class", ""),
                    planner_tier=raw_tier,
                    priority=prio,
                    attacker_premise=args_dict.get("attacker_premise", ""),
                    expected_failure=args_dict.get("expected_failure", ""),
                    seed_file=seed_file,
                    line_start=args_dict.get("line_start", 0),
                    line_end=args_dict.get("line_end", 0),
                    target_symbol=args_dict.get("target_symbol"),
                )
                if res.accepted:
                    pivots_spawned += 1
                payload = {
                    "ok": res.accepted,
                    "status_code": res.status_code,
                    "reason": res.reason,
                    "hypothesis_id": res.record.id if res.record is not None else None,
                }
                return AgentToolObservation(
                    observation_json=json.dumps(payload, ensure_ascii=False),
                    trace_step=AgentTraceStep(
                        step_index=step_index,
                        tool_name="propose_hypothesis",
                        target_path=seed_file[:260] or None,
                        symbol=(
                            str(args_dict["target_symbol"])[:128]
                            if args_dict.get("target_symbol")
                            else None
                        ),
                        ok=res.accepted,
                        status_code=res.status_code,
                        item_count=1 if res.accepted else 0,
                        elapsed_ms=(time.monotonic_ns() - t_start) // 1_000_000,
                    ),
                )

            if tool_name == "locate_code_context" and fast_locator is not None:
                loc_res = fast_locator.locate(
                    args_dict,
                    parent_trust_domain=loop.active_trust_domain,
                )
                if loc_res.degraded or loc_res.used_fallback_or_mixed:
                    locator_degraded_or_fallback = True
                return AgentToolObservation(
                    observation_json=loc_res.observation_json,
                    trace_step=AgentTraceStep(
                        step_index=step_index,
                        tool_name="locate_code_context",
                        ok=loc_res.ok,
                        status_code=loc_res.status_code,
                        item_count=loc_res.item_count,
                        truncated=loc_res.truncated,
                        elapsed_ms=loc_res.elapsed_ms,
                        reasons=loc_res.reasons,
                    ),
                )

            outcome = dispatcher.execute_readonly(
                step_index=step_index,
                tool_call_id=call_id,
                tool_name=tool_name,
                arguments=args_dict,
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

        def _verify_hook(
            candidate: HypothesisVerdictSubmission,
        ) -> VerifierResult[VerificationResult]:
            nonlocal citation_rejected_once
            ver_res = verify_hypothesis_evidence(
                self.verifier, candidate, sandbox=sandbox, gateway=self.gateway
            )
            mapped_status = (
                "FALSE_POSITIVE" if candidate.status == "DISPROVED" else "HIGH_CONFIDENCE"
            )
            stub_failures = check_verdict_substance(
                candidate.verdict_summary,
                candidate.remediation_suggestion,
                status=mapped_status,
            )
            if not ver_res.passed and ver_res.hallucination_rejected:
                citation_rejected_once = True
            if ver_res.passed and not stub_failures:
                return VerifierResult(
                    passed=True,
                    data=ver_res,
                    failures=(),
                    item_count=len(ver_res.citations),
                )
            all_failures = tuple([*ver_res.failures, *stub_failures])
            return VerifierResult(
                passed=False,
                data=ver_res,
                failures=all_failures,
                item_count=len(ver_res.citations),
                failure_status_code="STUB_SUMMARY_REJECTED"
                if ver_res.passed
                else "EVIDENCE_FAILED",
                repair_instruction=(
                    "Fix the failing citations or hollow redacted quotes (cite broader "
                    "unredacted lines >= 8 effective chars) and provide substantive summary/"
                    f"remediation, then resubmit `{TERMINAL_HYPOTHESIS_TOOL}`."
                ),
            )

        # Execute loop under scoped budgets (hyp_budget inside optional investigate_budget)
        # RedactionError is NEVER caught here — propagates Fail-Closed!
        try:
            if investigate_budget is not None:
                with investigate_budget.activate(), hyp_budget.bind_gateway(self.gateway):
                    loop_out = loop.run(
                        initial_messages=initial_messages,
                        readonly_handler=_handle_readonly,
                        verifier_hook=_verify_hook,
                    )
            else:
                with hyp_budget.bind_gateway(self.gateway):
                    loop_out = loop.run(
                        initial_messages=initial_messages,
                        readonly_handler=_handle_readonly,
                        verifier_hook=_verify_hook,
                    )
        except ScopedBudgetExceededError as exc:
            self.gateway.cache.exclude("CRITIC")
            investigate_tripped = bool(
                investigate_budget is not None
                and investigate_budget.scope_tripped
                and not hyp_budget.scope_tripped
            )
            drop_status: Literal["DROPPED_SINGLE_CAP", "DROPPED_GLOBAL_BUDGET"] = (
                "DROPPED_GLOBAL_BUDGET" if investigate_tripped else "DROPPED_SINGLE_CAP"
            )
            return _finish(
                HypothesisInvestigationResult(
                    hypothesis_id=hypothesis.id,
                    status=drop_status,
                    error_reason=str(exc)[:200],
                    steps_used=0,
                    tokens_used=hyp_budget.tokens_used,
                    llm_calls_used=hyp_budget.calls_used,
                    pivots_spawned=pivots_spawned,
                    cache_key=cache_key,
                    global_budget_tripped=investigate_tripped,
                ),
                "BUDGET_EXCEEDED",
            )

        verify_ms_val = loop_out.verifier_ms
        readonly_ms_val = loop_out.readonly_ms
        llm_ms_val = loop_out.llm_ms
        frozen_trace = filter_trace_for_audit_report(loop_out.trace)
        steps_used = loop_out.attempted_turns
        tokens_used = hyp_budget.tokens_used or loop_out.usage.total_tokens
        calls_used = hyp_budget.calls_used or loop_out.attempted_turns

        if loop_out.terminated_reason == "BUDGET_EXCEEDED":
            self.gateway.cache.exclude("CRITIC")
            investigate_tripped = bool(
                investigate_budget is not None and investigate_budget.scope_tripped
            )
            is_global_trip = bool(
                (self.gateway.budget.budget_tripped and not hyp_budget.scope_tripped)
                or (investigate_tripped and not hyp_budget.scope_tripped)
            )
            drop_status = "DROPPED_GLOBAL_BUDGET" if is_global_trip else "DROPPED_SINGLE_CAP"
            return _finish(
                HypothesisInvestigationResult(
                    hypothesis_id=hypothesis.id,
                    status=drop_status,
                    error_reason=(loop_out.error_reason or drop_status)[:200],
                    frozen_trace=frozen_trace,
                    raw_trace=tuple(loop_out.trace),
                    steps_used=steps_used,
                    tokens_used=tokens_used,
                    llm_calls_used=calls_used,
                    pivots_spawned=pivots_spawned,
                    hallucination_rejected=citation_rejected_once,
                    cache_key=cache_key,
                    global_budget_tripped=is_global_trip,
                ),
                loop_out.terminated_reason,
            )

        if loop_out.terminated_reason == "SUBMITTED" and loop_out.payload is not None:
            sub = loop_out.payload
            ver_res = cast(VerificationResult, loop_out.verifier_data)
            if (
                cache_key is not None
                and not loop_out.mixed_model
                and loop_out.pinned_endpoint_index == 0
                and not locator_degraded_or_fallback
                and not sub.status.startswith("DROPPED_")
                and ver_res.passed
                and pivots_spawned == 0
            ):
                try:
                    session_payload = CachedHypothesisSession(
                        submission=sub,
                        frozen_trace=frozen_trace,
                        had_hallucination_rejection=citation_rejected_once,
                    )
                    self.gateway.persist_structured_cache(
                        cache_key, session_payload, loop_out.usage
                    )
                except ValidationError as error:
                    self.gateway.cache.invalid_write("CRITIC", error)
            else:
                self.gateway.cache.exclude("CRITIC")
            return _finish(
                HypothesisInvestigationResult(
                    hypothesis_id=hypothesis.id,
                    status=sub.status,
                    confidence=sub.confidence,
                    verdict_summary=sub.verdict_summary,
                    remediation_suggestion=sub.remediation_suggestion,
                    model_used=loop_out.model_used,
                    evidence=ver_res.citations,
                    checklist=sub.checklist,
                    verification_status="PASSED",
                    hallucination_rejected=citation_rejected_once,
                    frozen_trace=frozen_trace,
                    raw_trace=tuple(loop_out.trace),
                    steps_used=steps_used,
                    tokens_used=tokens_used,
                    llm_calls_used=calls_used,
                    pivots_spawned=pivots_spawned,
                    cache_key=cache_key,
                    cache_hit=False,
                ),
                loop_out.terminated_reason,
            )

        self.gateway.cache.exclude("CRITIC")
        if loop_out.terminated_reason == "VERIFIER_FAILED" and loop_out.last_payload is not None:
            sub = loop_out.last_payload
            ver_res = cast(VerificationResult, loop_out.verifier_data)
            return _finish(
                HypothesisInvestigationResult(
                    hypothesis_id=hypothesis.id,
                    status="NEEDS_REVIEW",
                    confidence=sub.confidence,
                    verdict_summary=sub.verdict_summary,
                    remediation_suggestion=sub.remediation_suggestion,
                    model_used=loop_out.model_used,
                    error_reason="; ".join(loop_out.verifier_failures)[:200] or "VERIFIER_FAILED",
                    evidence=ver_res.citations,
                    checklist=sub.checklist,
                    verification_status="FAILED",
                    hallucination_rejected=citation_rejected_once,
                    frozen_trace=frozen_trace,
                    raw_trace=tuple(loop_out.trace),
                    steps_used=steps_used,
                    tokens_used=tokens_used,
                    llm_calls_used=calls_used,
                    pivots_spawned=pivots_spawned,
                    cache_key=cache_key,
                    hollow_redacted_downgrade=ver_res.hollow_redacted,
                ),
                loop_out.terminated_reason,
            )

        return _finish(
            HypothesisInvestigationResult(
                hypothesis_id=hypothesis.id,
                status="NEEDS_REVIEW",
                model_used=loop_out.model_used,
                error_reason=(loop_out.error_reason or loop_out.terminated_reason)[:200],
                evidence=[],
                checklist=[],
                verification_status="NOT_APPLICABLE",
                hallucination_rejected=citation_rejected_once,
                frozen_trace=frozen_trace,
                raw_trace=tuple(loop_out.trace),
                steps_used=steps_used,
                tokens_used=tokens_used,
                llm_calls_used=calls_used,
                pivots_spawned=pivots_spawned,
                cache_key=cache_key,
            ),
            loop_out.terminated_reason,
        )


def citations_to_anchors(citations: Sequence[EvidenceCitation]) -> list[AnchorRef]:
    return [
        AnchorRef(
            file_path=ev.file_path,
            line_start=ev.start_line,
            line_end=ev.end_line,
            symbol=None,
        )
        for ev in citations
        if ev.verified
    ]
