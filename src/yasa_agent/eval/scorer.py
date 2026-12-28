"""Objective frozen AuditReport (1.0 / 1.1) scoring and split/overall metric aggregation."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import ValidationError

from ..models import (
    AnyAuditReport,
    NormalizedFindingV1,
    RunStatus,
    parse_audit_report_json,
)
from .models import CaseEvalOutcome, CvePairCase, SplitMetrics, UsageStatus

_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
FROZEN_AUDIT_REPORT_VERSIONS: frozenset[str] = frozenset({"1.0", "1.1", "1.2"})


class ContractVersionError(ValueError):
    """Raised when an AuditReport does not satisfy frozen schema_version in {'1.0', '1.1'}."""


def normalize_cwe_family(tag: str) -> str:
    match = _CWE_RE.search(tag or "")
    if match:
        return f"CWE-{match.group(1)}"
    return (tag or "").strip().upper()


def validate_frozen_audit_report(
    raw: AnyAuditReport | Mapping[str, object] | str,
) -> AnyAuditReport:
    """Strictly validate that an input AuditReport declares a frozen version in {'1.0', '1.1'}."""
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ContractVersionError(f"Invalid AuditReport JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ContractVersionError("AuditReport JSON must be an object")
        raw = parsed
    if isinstance(raw, Mapping):
        if "schema_version" not in raw:
            raise ContractVersionError("AuditReport missing required 'schema_version' field")
        version = raw["schema_version"]
    elif isinstance(raw, AnyAuditReport):
        version = raw.schema_version
    else:
        raise ContractVersionError(f"Unsupported AuditReport input type: {type(raw).__name__}")

    if not isinstance(version, str) or version not in FROZEN_AUDIT_REPORT_VERSIONS:
        raise ContractVersionError(
            f"Expected frozen AuditReport schema_version in {sorted(FROZEN_AUDIT_REPORT_VERSIONS)}"
        )
    try:
        if isinstance(raw, AnyAuditReport):
            # Check nested data again in case a model was mutated after construction.
            return type(raw).model_validate(raw.model_dump())
        return parse_audit_report_json(raw)
    except (ValidationError, ValueError, TypeError) as exc:
        raise ContractVersionError(f"Invalid frozen AuditReport payload: {exc}") from exc


def finding_matches_case(
    finding: NormalizedFindingV1,
    case: CvePairCase,
    *,
    line_tolerance: int = 5,
) -> bool:
    """Match a NormalizedFinding against a CvePairCase by CWE, POSIX path, and line window."""
    if normalize_cwe_family(finding.cwe_tag) != normalize_cwe_family(case.cwe_tag):
        return False

    lo = max(1, case.target_lines[0] - line_tolerance)
    hi = case.target_lines[1] + line_tolerance

    if finding.sink_file == case.target_file and lo <= finding.sink_line <= hi:
        return True

    for hop in finding.hops:
        if hop.file_path != case.target_file:
            continue
        if hop.start_line <= hi and hop.end_line >= lo:
            return True
    return False


def score_phase_report(
    report: AnyAuditReport | Mapping[str, object] | str | None,
    case: CvePairCase,
    *,
    phase: Literal["pre", "post"],
    line_tolerance: int = 5,
    use_verdicts: bool = True,
) -> tuple[str, RunStatus | None, list[str], list[str]]:
    """Score a single pre-patch or post-patch AuditReport against a CvePairCase."""
    if report is None:
        return "EVAL_ERROR", None, [], [f"{phase}: missing AuditReport"]

    try:
        validated = validate_frozen_audit_report(report)
    except ContractVersionError as exc:
        return "EVAL_ERROR", None, [], [f"{phase}: {exc}"]

    run_status = validated.run_status
    if run_status in {"CONFIG_ERROR", "TIMED_OUT", "ENGINE_ERROR", "INVALID_OUTPUT"}:
        return "EVAL_ERROR", run_status, [], [f"{phase}: scan failed ({run_status})"]

    if case.target_file in validated.scan_diagnostics.parse_failures:
        reason = validated.scan_diagnostics.parse_failures[case.target_file]
        return (
            "EVAL_ERROR",
            run_status,
            [],
            [f"{phase}: target_file parse failure ({reason})"],
        )

    matched_findings = [
        f
        for f in validated.findings
        if finding_matches_case(f, case, line_tolerance=line_tolerance)
    ]

    if not use_verdicts:
        matched_ids = sorted({f.finding_id for f in matched_findings})
        if phase == "pre":
            return ("TP" if matched_ids else "FN"), run_status, matched_ids, []
        return ("POST_PATCH_FP" if matched_ids else "TN_PATCHED"), run_status, matched_ids, []

    verdict_by_id = {v.finding_id: v for v in validated.verdicts}
    positive_ids: list[str] = []
    has_budget_skipped = False
    has_llm_error = False
    notes: list[str] = []

    for finding in matched_findings:
        verdict = verdict_by_id.get(finding.finding_id)
        if verdict is None:
            has_llm_error = True
            notes.append(f"{phase}: missing verdict for finding {finding.finding_id}")
            continue
        if (
            verdict.status == "HIGH_CONFIDENCE"
            and verdict.verification_status == "PASSED"
            and not verdict.hallucination_rejected
        ):
            positive_ids.append(finding.finding_id)
        elif verdict.status == "BUDGET_SKIPPED":
            has_budget_skipped = True
        elif verdict.status == "LLM_ERROR":
            has_llm_error = True

    unique_positive = sorted(set(positive_ids))
    if unique_positive:
        return (
            ("TP" if phase == "pre" else "POST_PATCH_FP"),
            run_status,
            unique_positive,
            notes,
        )

    if has_budget_skipped:
        notes.append(f"{phase}: matching finding skipped due to budget")
        return "BUDGET_SKIPPED", run_status, [], notes

    if has_llm_error:
        notes.append(f"{phase}: matching finding failed with LLM_ERROR")
        return "EVAL_ERROR", run_status, [], notes

    if validated.telemetry.budget_tripped and any(
        v.status == "BUDGET_SKIPPED" for v in validated.verdicts
    ):
        notes.append(f"{phase}: run budget tripped with skipped verdicts")
        return "BUDGET_SKIPPED", run_status, [], notes

    if phase == "pre":
        return "FN", run_status, [], notes
    return "TN_PATCHED", run_status, [], notes


def score_case_pair(
    case: CvePairCase,
    *,
    pre_report: AnyAuditReport | Mapping[str, object] | str | None,
    post_report: AnyAuditReport | Mapping[str, object] | str | None,
    line_tolerance: int = 5,
    use_verdicts: bool = True,
    tokens_used: int = 0,
    cache_hits: int = 0,
    extra_notes: Sequence[str] = (),
) -> CaseEvalOutcome:
    """Produce an objective CaseEvalOutcome from frozen pre-patch and post-patch AuditReports."""
    pre_status, pre_run, pre_ids, pre_notes = score_phase_report(
        pre_report, case, phase="pre", line_tolerance=line_tolerance, use_verdicts=use_verdicts
    )
    post_status, post_run, post_ids, post_notes = score_phase_report(
        post_report, case, phase="post", line_tolerance=line_tolerance, use_verdicts=use_verdicts
    )
    return CaseEvalOutcome(
        case_id=case.case_id,
        split=case.split,
        language=case.language,
        cwe_tag=case.cwe_tag,
        pre_patch_status=pre_status,  # type: ignore[arg-type]
        post_patch_status=post_status,  # type: ignore[arg-type]
        pre_run_status=pre_run,
        post_run_status=post_run,
        matched_pre_finding_ids=pre_ids,
        matched_post_finding_ids=post_ids,
        tokens_used=tokens_used,
        cache_hits=cache_hits,
        notes=[*pre_notes, *post_notes, *extra_notes],
    )


def _safe_div(num: int, den: int) -> float:
    return round(num / den, 6) if den > 0 else 0.0


def aggregate_split_metrics(
    outcomes: Sequence[CaseEvalOutcome],
    *,
    tokens_by_tier: Mapping[str, int] | None = None,
    usage_status: UsageStatus = "none",
    cache_hits: int = 0,
    cache_misses: int = 0,
    llm_calls_used: int = 0,
) -> SplitMetrics:
    """Aggregate case outcomes into SplitMetrics with safe zero-denominator handling."""
    tp = sum(1 for o in outcomes if o.pre_patch_status == "TP")
    fn = sum(1 for o in outcomes if o.pre_patch_status == "FN")
    tn_patched = sum(1 for o in outcomes if o.post_patch_status == "TN_PATCHED")
    post_patch_fp = sum(1 for o in outcomes if o.post_patch_status == "POST_PATCH_FP")

    eval_error_count = sum(
        (1 if o.pre_patch_status == "EVAL_ERROR" else 0)
        + (1 if o.post_patch_status == "EVAL_ERROR" else 0)
        for o in outcomes
    )
    budget_skipped_count = sum(
        (1 if o.pre_patch_status == "BUDGET_SKIPPED" else 0)
        + (1 if o.post_patch_status == "BUDGET_SKIPPED" else 0)
        for o in outcomes
    )

    recall = _safe_div(tp, tp + fn)
    precision = _safe_div(tp, tp + post_patch_fp)
    elim_rate = _safe_div(tn_patched, tn_patched + post_patch_fp)
    f1 = (
        round((2 * precision * recall) / (precision + recall), 6)
        if (precision + recall) > 0
        else 0.0
    )

    tiers = {"fast": 0, "strong": 0, **{k: int(v) for k, v in (tokens_by_tier or {}).items()}}
    total_tokens = sum(tiers.values())

    return SplitMetrics(
        total_cases=len(outcomes),
        tp=tp,
        fn=fn,
        tn_patched=tn_patched,
        post_patch_fp=post_patch_fp,
        eval_error_count=eval_error_count,
        budget_skipped_count=budget_skipped_count,
        recall=recall,
        precision=precision,
        post_patch_fp_elimination_rate=elim_rate,
        f1=f1,
        total_tokens=total_tokens,
        llm_calls_used=llm_calls_used,
        tokens_by_tier=tiers,
        usage_status=usage_status,
        cache_hits=cache_hits,
        cache_misses=cache_misses,
    )
