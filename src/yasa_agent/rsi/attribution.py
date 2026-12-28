"""Train-only 4-way failure attribution with strict Holdout isolation and engine-gap leads."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from ..artifacts import default_rule_path_for_language
from ..eval.baselines import CaseReports
from ..eval.dataset import LoadedBenchmark, export_case_snapshots
from ..eval.models import (
    CvePairCase,
    FailureAttribution,
    FailureCategory,
    UpstreamEngineLead,
)
from ..eval.scorer import finding_matches_case, normalize_cwe_family
from ..gateway import (
    BudgetExceededError,
    ModelGatewayError,
    SchemaValidationFailedError,
    TieredModelGateway,
)
from ..jsts_lexer import is_jsts_path
from ..models import AnyAuditReport, combined_sha256

_BUILTIN_IGNORE_CALLS = {
    "str",
    "int",
    "float",
    "bool",
    "list",
    "dict",
    "set",
    "tuple",
    "len",
    "print",
    "range",
    "isinstance",
    "type",
    "get",
    "strip",
    "split",
    "join",
    "read",
    "encode",
    "decode",
}

_SANITIZER_HINT_TOKENS = ("sanitize", "validate", "escape", "quote", "basename", "resolve", "allow")


class HoldoutLeakageError(ValueError):
    """Raised immediately if any holdout or unverified case enters attribution or patching."""


class _LlmAttributionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)

    category: FailureCategory
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    suggested_symbol: str | None = None


@dataclass(frozen=True, slots=True)
class AttributionResult:
    attributions: list[FailureAttribution]
    upstream_leads: list[UpstreamEngineLead]


def assert_train_cases_only(
    benchmark: LoadedBenchmark,
    cases: Sequence[CvePairCase],
) -> None:
    """Verify against the locked manifest that EVERY case belongs strictly to split == 'train'."""
    for case in cases:
        locked_split = benchmark.split_by_case_id.get(case.case_id)
        if locked_split is None:
            raise HoldoutLeakageError(
                f"Case '{case.case_id}' is not registered in the locked benchmark manifest"
            )
        if locked_split != "train" or case.split != "train":
            raise HoldoutLeakageError(
                f"Holdout leakage blocked: case '{case.case_id}' has locked split "
                f"'{locked_split}' (payload split '{case.split}')"
            )


def _call_name(node: ast.Call) -> str | None:
    func = node.func
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
        return ".".join(reversed(parts))
    return None


_JS_CALL_ATTR_RE = re.compile(r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$.]*)\s*\(")
_JS_IGNORE_CALLS: frozenset[str] = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "function",
        "return",
        "typeof",
        "console.log",
        "String",
        "Number",
        "Boolean",
        "Array",
        "Object",
        "res.send",
        "res.json",
        "res.status",
    }
)


def _rule_rel_path_for_case(case: CvePairCase) -> str:
    if case.language == "python":
        return default_rule_path_for_language("python").as_posix()
    if case.language in {"javascript", "typescript"}:
        return default_rule_path_for_language("javascript").as_posix()
    lang = "javascript" if is_jsts_path(case.target_file) else "python"
    return default_rule_path_for_language(lang).as_posix()


def _extract_calls_near_lines(
    source_file: Path,
    target_lines: tuple[int, int],
    *,
    line_tolerance: int = 5,
) -> tuple[list[str], str]:
    if not source_file.is_file():
        return [], ""
    text = source_file.read_bytes().decode("utf-8", errors="replace")
    lo = max(1, target_lines[0] - line_tolerance)
    hi = target_lines[1] + line_tolerance

    if is_jsts_path(source_file.name):
        lines = text.splitlines()
        calls: list[str] = []
        for ln in range(lo, min(hi, len(lines)) + 1):
            line = lines[ln - 1]
            for m in _JS_CALL_ATTR_RE.finditer(line):
                name = m.group(1)
                if name and name not in _JS_IGNORE_CALLS and name not in calls:
                    calls.append(name)
        return calls, text

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return [], text

    calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            ln = getattr(node, "lineno", 0)
            if lo <= ln <= hi:
                name = _call_name(node)
                if name and name not in _BUILTIN_IGNORE_CALLS and name not in calls:
                    calls.append(name)
    return calls, text


def _known_rule_fsigs(merged_rules: Sequence[Mapping[str, object]]) -> tuple[set[str], set[str]]:
    sinks: set[str] = set()
    sanitizers: set[str] = set()
    for entry in merged_rules:
        sinks_obj = entry.get("sinks")
        if isinstance(sinks_obj, Mapping):
            for items in sinks_obj.values():
                if isinstance(items, Sequence):
                    for item in items:
                        if isinstance(item, Mapping) and isinstance(item.get("fsig"), str):
                            sinks.add(item["fsig"])
        san_obj = entry.get("sanitizers")
        if isinstance(san_obj, Mapping):
            for items in san_obj.values():
                if isinstance(items, Sequence):
                    for item in items:
                        if isinstance(item, Mapping) and isinstance(item.get("fsig"), str):
                            sanitizers.add(item["fsig"])
    return sinks, sanitizers


def _make_lead(
    *,
    case: CvePairCase,
    yasa_version: str | None,
    gap_type: str,
    summary: str,
    repro_notes: str,
) -> UpstreamEngineLead:
    cwe_family = normalize_cwe_family(case.cwe_tag)
    lead_id = combined_sha256(case.case_id, cwe_family, yasa_version or "unknown", gap_type)[:16]
    return UpstreamEngineLead(
        lead_id=lead_id,
        case_id=case.case_id,
        cwe_tag=case.cwe_tag,
        yasa_version=yasa_version,
        gap_type=gap_type,
        summary=summary,
        repro_notes=repro_notes,
    )


def _check_engine_gap_report(
    case: CvePairCase,
    report: AnyAuditReport | None,
    phase: Literal["pre", "post"],
) -> UpstreamEngineLead | None:
    if report is None:
        return None
    diag = report.scan_diagnostics
    if case.target_file in diag.parse_failures:
        reason = diag.parse_failures[case.target_file]
        is_js = case.language in {"javascript", "typescript"} or (
            case.language == "auto" and is_jsts_path(case.target_file)
        )
        gap_type = "jsts_parse_failure" if is_js else "uast4py_parse_failure"
        parser_label = "JS/TS" if is_js else "uast4py"
        return _make_lead(
            case=case,
            yasa_version=diag.yasa_version,
            gap_type=gap_type,
            summary=f"{phase}_patch parse failure on {case.target_file}: {reason}",
            repro_notes=(
                f"Target file '{case.target_file}' failed {parser_label} parsing during "
                f"{phase}_patch analysis (exit_code={diag.yasa_exit_code}). "
                f"Investigate parser grammar support."
            ),
        )
    if diag.run_status in {"TIMED_OUT", "ENGINE_ERROR", "INVALID_OUTPUT"}:
        return _make_lead(
            case=case,
            yasa_version=diag.yasa_version,
            gap_type=f"engine_{diag.run_status.lower()}",
            summary=f"{phase}_patch scan terminated with {diag.run_status}",
            repro_notes=(
                f"Engine status={diag.run_status}, timed_out={diag.timed_out}, "
                f"timeout_seconds={diag.timeout_seconds}, mem_env={diag.mem_limit_env_mb}MB."
            ),
        )
    return None


def attribute_train_failures(
    benchmark: LoadedBenchmark,
    case_reports: Mapping[str, CaseReports],
    *,
    merged_rules: Sequence[Mapping[str, object]] = (),
    gateway: TieredModelGateway | None = None,
    git_bin: str | None = None,
) -> AttributionResult:
    """Attribute ONLY train-set failures into 4 categories and collect deduplicated engine leads."""
    # Mandatory whole-batch Holdout guard BEFORE touching any report or LLM!
    assert_train_cases_only(benchmark, [cr.case for cr in case_reports.values()])

    known_sinks, known_sanitizers = _known_rule_fsigs(merged_rules)
    attributions: list[FailureAttribution] = []
    leads_by_id: dict[str, UpstreamEngineLead] = {}

    for case_id in sorted(case_reports):
        cr = case_reports[case_id]
        case = cr.case
        outcome = cr.outcome

        # 1. Engine errors stay EVAL_ERROR -> diagnostic UpstreamEngineLead only (no patch)
        for phase, rep in (("pre", cr.pre_report), ("post", cr.post_report)):
            lead = _check_engine_gap_report(case, rep, phase)  # type: ignore[arg-type]
            if lead is not None:
                leads_by_id[lead.lead_id] = lead

        # 2. Valid Train FN attribution
        if outcome.pre_patch_status == "FN" and cr.pre_report is not None:
            pre_rep = cr.pre_report
            matched_raw = [
                f
                for f in pre_rep.findings
                if finding_matches_case(f, case, line_tolerance=benchmark.manifest.line_tolerance)
            ]
            if matched_raw:
                verdict_by_id = {v.finding_id: v for v in pre_rep.verdicts}
                dropped_in_pf = any(
                    verdict_by_id.get(f.finding_id) is not None
                    and (verdict_by_id[f.finding_id].falsification_summary or "").startswith(
                        "[PRE_FILTER]"
                    )
                    for f in matched_raw
                )
                target_pb = (
                    "artifacts/playbooks/prefilter_v1.md"
                    if dropped_in_pf
                    else "artifacts/playbooks/critic_v1.md"
                )
                attributions.append(
                    FailureAttribution(
                        case_id=case.case_id,
                        failure_type="FN",
                        category="PLAYBOOK_MISJUDGMENT",
                        confidence=0.95,
                        summary=(
                            f"YASA detected matching finding(s) on {case.target_file}, "
                            f"but LLM verdict/verification did not pass HIGH_CONFIDENCE."
                        ),
                        suggested_target_artifact=target_pb,
                        suggested_symbol_or_hint=matched_raw[0].rule_name,
                        deterministic=True,
                    )
                )
            else:
                attr, opt_lead = _attribute_missing_pre_finding(
                    benchmark, case, pre_rep, known_sinks, gateway=gateway, git_bin=git_bin
                )
                if attr is not None:
                    attributions.append(attr)
                if opt_lead is not None:
                    leads_by_id[opt_lead.lead_id] = opt_lead

        # 3. Valid Train POST_PATCH_FP attribution
        if outcome.post_patch_status == "POST_PATCH_FP" and cr.post_report is not None:
            attr = _attribute_post_patch_fp(benchmark, case, known_sanitizers, git_bin=git_bin)
            attributions.append(attr)

    return AttributionResult(
        attributions=attributions,
        upstream_leads=[leads_by_id[k] for k in sorted(leads_by_id)],
    )


def _attribute_missing_pre_finding(
    benchmark: LoadedBenchmark,
    case: CvePairCase,
    pre_report: AnyAuditReport,
    known_sinks: set[str],
    *,
    gateway: TieredModelGateway | None,
    git_bin: str | None,
) -> tuple[FailureAttribution | None, UpstreamEngineLead | None]:
    calls: list[str] = []
    source_text = ""
    try:
        with export_case_snapshots(
            case, manifest_dir=benchmark.manifest_dir, offline=True, git_bin=git_bin
        ) as snap:
            calls, source_text = _extract_calls_near_lines(
                snap.pre_dir / case.target_file,
                case.target_lines,
                line_tolerance=benchmark.manifest.line_tolerance,
            )
    except Exception:  # noqa: BLE001
        calls, source_text = [], ""

    unmodeled = [c for c in calls if c not in known_sinks]
    if unmodeled:
        hint = unmodeled[0]
        return (
            FailureAttribution(
                case_id=case.case_id,
                failure_type="FN",
                category="MISSING_SOURCE_SINK",
                confidence=0.9,
                summary=(
                    f"Clean YASA scan missed {case.target_file}:{case.target_lines}; "
                    f"unmodeled sink call '{hint}' found near target lines."
                ),
                suggested_target_artifact=_rule_rel_path_for_case(case),
                suggested_symbol_or_hint=hint,
                deterministic=True,
            ),
            None,
        )

    # Optional strong-tier assisted attribution when deterministic rule check is inconclusive
    if gateway is not None and source_text.strip():
        prompt = (
            f"Classify why static taint scan missed {case.cwe_tag} at "
            f"{case.target_file}:{case.target_lines}.\n"
            f"Choose category from MISSING_SOURCE_SINK, MISSING_SANITIZER, "
            f"PLAYBOOK_MISJUDGMENT, YASA_ENGINE_GAP.\n"
            f"Return JSON: category, confidence, summary, suggested_symbol.\n\n"
            f"{source_text[:4000]}"
        )
        try:
            resp = gateway.call_structured(
                "strong", prompt, _LlmAttributionResponse, temperature=0.0
            )
            sym = resp.data.suggested_symbol
            # Reject fabricated symbol citations not present in actual Train source!
            if sym and sym.strip() not in source_text:
                sym = None
            cat = resp.data.category
            if cat == "YASA_ENGINE_GAP":
                lead = _make_lead(
                    case=case,
                    yasa_version=pre_report.yasa_version,
                    gap_type="engine_taint_miss",
                    summary=resp.data.summary,
                    repro_notes=(
                        f"Train case {case.case_id} ({case.target_file}:{case.target_lines})."
                    ),
                )
                return (
                    FailureAttribution(
                        case_id=case.case_id,
                        failure_type="FN",
                        category="YASA_ENGINE_GAP",
                        confidence=resp.data.confidence,
                        summary=resp.data.summary,
                        suggested_target_artifact=None,
                        suggested_symbol_or_hint=None,
                        deterministic=False,
                    ),
                    lead,
                )
            if cat == "MISSING_SOURCE_SINK" and sym:
                return (
                    FailureAttribution(
                        case_id=case.case_id,
                        failure_type="FN",
                        category="MISSING_SOURCE_SINK",
                        confidence=resp.data.confidence,
                        summary=resp.data.summary,
                        suggested_target_artifact=_rule_rel_path_for_case(case),
                        suggested_symbol_or_hint=sym,
                        deterministic=False,
                    ),
                    None,
                )
            if cat == "PLAYBOOK_MISJUDGMENT":
                return (
                    FailureAttribution(
                        case_id=case.case_id,
                        failure_type="FN",
                        category="PLAYBOOK_MISJUDGMENT",
                        confidence=resp.data.confidence,
                        summary=resp.data.summary,
                        suggested_target_artifact="artifacts/playbooks/critic_v1.md",
                        suggested_symbol_or_hint=sym,
                        deterministic=False,
                    ),
                    None,
                )
        except (BudgetExceededError, SchemaValidationFailedError, ModelGatewayError):
            pass

    # Fallback: engine limitation when sinks are already modeled but taint did not propagate
    lead = _make_lead(
        case=case,
        yasa_version=pre_report.yasa_version,
        gap_type="engine_taint_gap",
        summary=(
            f"YASA missed taint flow to {case.target_file}:{case.target_lines} "
            f"even though candidate sink is already modeled or no unmodeled call was found."
        ),
        repro_notes=f"Reproduce on train case '{case.case_id}' ({case.cwe_tag}).",
    )
    return (
        FailureAttribution(
            case_id=case.case_id,
            failure_type="FN",
            category="YASA_ENGINE_GAP",
            confidence=0.8,
            summary=lead.summary,
            suggested_target_artifact=None,
            suggested_symbol_or_hint=None,
            deterministic=True,
        ),
        lead,
    )


def _attribute_post_patch_fp(
    benchmark: LoadedBenchmark,
    case: CvePairCase,
    known_sanitizers: set[str],
    *,
    git_bin: str | None,
) -> FailureAttribution:
    calls: list[str] = []
    try:
        with export_case_snapshots(
            case, manifest_dir=benchmark.manifest_dir, offline=True, git_bin=git_bin
        ) as snap:
            calls, _ = _extract_calls_near_lines(
                snap.post_dir / case.target_file,
                case.target_lines,
                line_tolerance=benchmark.manifest.line_tolerance,
            )
    except Exception:  # noqa: BLE001
        calls = []

    sanitizer_candidates = [
        c
        for c in calls
        if c not in known_sanitizers and any(tok in c.lower() for tok in _SANITIZER_HINT_TOKENS)
    ]
    if sanitizer_candidates:
        hint = sanitizer_candidates[0]
        return FailureAttribution(
            case_id=case.case_id,
            failure_type="POST_PATCH_FP",
            category="MISSING_SANITIZER",
            confidence=0.9,
            summary=(f"Post-patch code invokes sanitizer/validator '{hint}' not modeled in rules."),
            suggested_target_artifact=_rule_rel_path_for_case(case),
            suggested_symbol_or_hint=hint,
            deterministic=True,
        )

    return FailureAttribution(
        case_id=case.case_id,
        failure_type="POST_PATCH_FP",
        category="PLAYBOOK_MISJUDGMENT",
        confidence=0.85,
        summary=(
            f"Critic still flagged post-patch {case.target_file}:{case.target_lines} as "
            f"HIGH_CONFIDENCE despite guard/allowlist fix."
        ),
        suggested_target_artifact="artifacts/playbooks/critic_v1.md",
        suggested_symbol_or_hint=None,
        deterministic=True,
    )
