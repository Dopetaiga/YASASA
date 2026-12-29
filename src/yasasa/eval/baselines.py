"""Shared run-level budget observer and 4-baseline benchmark evaluation orchestrator."""

from __future__ import annotations

import json
import tempfile
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from .. import __version__
from ..artifacts import (
    DEFAULT_PLAYBOOK_RELATIVE_PATHS,
    default_rule_path_for_language,
    load_playbooks,
    load_rule_bundle,
)
from ..config import Settings
from ..gateway import (
    BudgetExceededError,
    CacheContext,
    ModelGatewayError,
    SchemaValidationFailedError,
    TieredModelGateway,
)
from ..gateway.budget import Tier, Usage
from ..jsts_lexer import is_jsts_path
from ..languages import (
    JAVASCRIPT_PROFILE,
    PYTHON_PROFILE,
    LanguageProfile,
    ResolvedLanguage,
)
from ..models import (
    AnyAuditReport,
    AuditReport,
    AuditReportV1,
    AuditReportV11,
    AuditVerdict,
    AuditVerdictV1,
    EvidenceCitation,
    NormalizedFinding,
    NormalizedFindingV1,
    RunStatus,
    RunTelemetry,
    ScanDiagnostics,
    TraceHop,
    combined_sha256,
    compute_finding_id,
)
from ..pipeline import AuditPipeline, EvidenceVerifier
from ..pipeline.agent_critic import _policy_version_hash
from ..runner import CommandBuilder, YasaPythonRunner, compute_directory_fingerprint
from ..runtime_diagnostics import emit, enabled
from ..tools.runtime_memory import DEFAULT_OPTIONS, RuntimeOptions
from .config import ExperimentSettings
from .dataset import DatasetConfigError, LoadedBenchmark, export_case_snapshots
from .models import (
    BaselineKind,
    BaselineResult,
    CaseEvalOutcome,
    CvePairCase,
    EvalReport,
    ExperimentRunStatus,
    UsageStatus,
)
from .scorer import FROZEN_AUDIT_REPORT_VERSIONS, aggregate_split_metrics, score_case_pair

_PURE_YASA_DEFAULT_RULES = [
    {
        "checkerIds": ["taint_flow_python_input"],
        "entrypoints": [],
        "sources": {"TaintSource": []},
        "sinks": {
            "FuncCallTaintSink": [
                {"fsig": "os.system", "args": [0], "attribute": "CWE-78:CommandInjection"}
            ]
        },
        "sanitizers": {"TaintSanitizer": []},
    }
]

_PURE_YASA_DEFAULT_JS_RULES = [
    {
        "checkerIds": ["taint_flow_js_input"],
        "entrypoints": [],
        "sources": {
            "TaintSource": [
                {"path": "req.query", "scopeFile": "", "scopeFunc": ""},
                {"path": "req.body", "scopeFile": "", "scopeFunc": ""},
                {"path": "req.params", "scopeFile": "", "scopeFunc": ""},
            ]
        },
        "sinks": {
            "FuncCallTaintSink": [
                {
                    "fsig": "child_process.exec",
                    "args": [0],
                    "attribute": "CWE-78:CommandInjection",
                }
            ]
        },
        "sanitizers": {"TaintSanitizer": []},
    }
]

_RULE_DRIVEN_BASELINES: frozenset[str] = frozenset(
    {
        "yasa_single_shot",
        "yasa_agent_round_0",
        "yasa_agent_locator",
        "yasa_agent_round_n",
    }
)


def resolve_eval_case_profile(
    case: CvePairCase,
    *,
    global_language: str = "auto",
) -> LanguageProfile:
    """Resolve one case's YASA profile strictly from its language/suffix (no Holdout vote)."""
    if case.language == "python":
        return PYTHON_PROFILE
    if case.language in {"javascript", "typescript"}:
        return JAVASCRIPT_PROFILE
    if is_jsts_path(case.target_file):
        return JAVASCRIPT_PROFILE
    if Path(case.target_file).suffix.lower() in PYTHON_PROFILE.source_extensions:
        return PYTHON_PROFILE
    if global_language in {"javascript", "typescript"}:
        return JAVASCRIPT_PROFILE
    return PYTHON_PROFILE


def _bucket_rules_by_language(
    rule_paths: Sequence[str | Path] | None,
    *,
    base_dir: Path | None,
    active_languages: set[ResolvedLanguage],
) -> tuple[dict[ResolvedLanguage, list[Path | str]], str]:
    """Bucket rule files by declared checkerIds so Python & JS/TS YASA scans stay cleanly split."""
    buckets: dict[ResolvedLanguage, list[Path | str]] = {"python": [], "javascript": []}
    if rule_paths:
        for raw in rule_paths:
            candidate = Path(raw)
            resolved = (
                candidate
                if (candidate.is_absolute() or base_dir is None)
                else (base_dir / candidate)
            )
            matched_lang = False
            try:
                payload = json.loads(resolved.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                payload = None
            if isinstance(payload, list):
                checkers = {
                    cid
                    for entry in payload
                    if isinstance(entry, dict)
                    for cid in (entry.get("checkerIds") or ())
                    if isinstance(cid, str)
                }
                if PYTHON_PROFILE.default_checker_id in checkers:
                    buckets["python"].append(raw)
                    matched_lang = True
                if JAVASCRIPT_PROFILE.default_checker_id in checkers:
                    buckets["javascript"].append(raw)
                    matched_lang = True
            if not matched_lang:
                buckets["python"].append(raw)

    for lang in ("python", "javascript"):
        if not buckets[lang]:
            buckets[lang] = [default_rule_path_for_language(lang)]

    langs_ordered: list[ResolvedLanguage] = sorted(active_languages) or ["python"]
    if len(langs_ordered) == 1:
        only_lang = langs_ordered[0]
        combined_hash = load_rule_bundle(
            buckets[only_lang], base_dir=base_dir
        ).manifest.rule_bundle_hash
    else:
        parts: list[object] = []
        for lang in langs_ordered:
            h = load_rule_bundle(buckets[lang], base_dir=base_dir).manifest.rule_bundle_hash
            parts.append(f"{lang}:{h}")
        combined_hash = combined_sha256(*parts)
    return buckets, combined_hash


class _SinglePassResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)

    vulnerable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    line: int = Field(ge=1)
    symbol: str


@dataclass(frozen=True, slots=True)
class _SettlementEvent:
    tier: Tier
    total_tokens: int
    estimated: bool
    is_retry: bool
    cached_tokens: int | None


@dataclass(frozen=True, slots=True)
class UsageSlice:
    tokens_by_tier: dict[str, int]
    total_tokens: int
    llm_calls_used: int
    usage_status: UsageStatus
    cache_hits: int
    cache_misses: int
    retries: int = 0
    known_cache_requests: int = 0
    cached_tokens: int | None = None


class RunBudgetLedger:
    """Read-only observer of one shared TieredModelGateway without mutating BudgetTracker."""

    def __init__(self, gateway: TieredModelGateway) -> None:
        self.gateway = gateway
        self._events: list[_SettlementEvent] = []

        def _on_settlement(tier: Tier, _reserved: int, usage: Usage) -> None:
            self._events.append(
                _SettlementEvent(
                    tier=tier,
                    total_tokens=usage.total_tokens,
                    estimated=usage.estimated,
                    is_retry=usage.is_retry,
                    cached_tokens=usage.cached_tokens,
                )
            )

        gateway.budget.add_settlement_listener(_on_settlement)

    @property
    def budget_tripped(self) -> bool:
        return bool(self.gateway.budget.budget_tripped)

    @property
    def overrun_warnings(self) -> list[str]:
        return list(self.gateway.budget.overrun_warnings)

    def cursor(self) -> tuple[int, int, int, int]:
        tel = self.gateway.telemetry_fields()
        return (
            len(self._events),
            int(tel["llm_calls_used"]),  # type: ignore[arg-type]
            int(tel["cache_hits"]),  # type: ignore[arg-type]
            int(tel["cache_misses"]),  # type: ignore[arg-type]
        )

    def slice_since(self, start_cursor: tuple[int, int, int, int]) -> UsageSlice:
        ev_idx, calls_start, hits_start, misses_start = start_cursor
        tel = self.gateway.telemetry_fields()
        events = self._events[ev_idx:]
        tiers = {"fast": 0, "strong": 0}
        actual_n = 0
        estimated_n = 0
        for ev in events:
            tiers[ev.tier] = tiers.get(ev.tier, 0) + ev.total_tokens
            if ev.estimated:
                estimated_n += 1
            else:
                actual_n += 1

        if actual_n == 0 and estimated_n == 0:
            usage_status: UsageStatus = "none"
        elif estimated_n == 0:
            usage_status = "actual"
        elif actual_n == 0:
            usage_status = "estimated"
        else:
            usage_status = "mixed"

        known = [e.cached_tokens for e in events if e.cached_tokens is not None]
        return UsageSlice(
            retries=sum(e.is_retry for e in events),
            known_cache_requests=len(known),
            cached_tokens=sum(known) if known else None,
            tokens_by_tier=tiers,
            total_tokens=sum(tiers.values()),
            llm_calls_used=max(0, int(tel["llm_calls_used"]) - calls_start),  # type: ignore[arg-type]
            usage_status=usage_status,
            cache_hits=max(0, int(tel["cache_hits"]) - hits_start),  # type: ignore[arg-type]
            cache_misses=max(0, int(tel["cache_misses"]) - misses_start),  # type: ignore[arg-type]
        )


def combine_usage_slices(slices: Sequence[UsageSlice]) -> UsageSlice:
    tiers = {"fast": 0, "strong": 0}
    calls = 0
    hits = 0
    misses = 0
    saw_actual = False
    saw_estimated = False

    for sl in slices:
        for k, v in sl.tokens_by_tier.items():
            tiers[k] = tiers.get(k, 0) + v
        calls += sl.llm_calls_used
        hits += sl.cache_hits
        misses += sl.cache_misses
        if sl.usage_status == "actual":
            saw_actual = True
        elif sl.usage_status == "estimated":
            saw_estimated = True
        elif sl.usage_status == "mixed":
            saw_actual = True
            saw_estimated = True

    if saw_actual and saw_estimated:
        status: UsageStatus = "mixed"
    elif saw_actual:
        status = "actual"
    elif saw_estimated:
        status = "estimated"
    else:
        status = "none"

    known = [sl.cached_tokens for sl in slices if sl.cached_tokens is not None]
    return UsageSlice(
        retries=sum(sl.retries for sl in slices),
        known_cache_requests=sum(sl.known_cache_requests for sl in slices),
        cached_tokens=sum(known) if known else None,
        tokens_by_tier=tiers,
        total_tokens=sum(tiers.values()),
        llm_calls_used=calls,
        usage_status=status,
        cache_hits=hits,
        cache_misses=misses,
    )


@dataclass
class CaseReports:
    case: CvePairCase
    pre_report: AnyAuditReport | None
    post_report: AnyAuditReport | None
    outcome: CaseEvalOutcome
    usage: UsageSlice


@dataclass
class BaselineEvaluation:
    """BaselineResult plus underlying frozen AuditReport 1.0/1.1 objects for Train attribution."""

    result: BaselineResult
    case_reports: dict[str, CaseReports] = field(default_factory=dict)
    yasa_version: str | None = None
    warnings: list[str] = field(default_factory=list)


def _project_for_eval_scoring(report: AnyAuditReport | None) -> AnyAuditReport | None:
    """During pre-freeze dev, project a 1.2-draft report to strict AuditReportV11 ONLY if valid.

    Reports containing 1.2-only tools (search_code / locate_code_context) are intentionally NOT
    projected and remain 1.2-draft until 1.2 is frozen in FROZEN_AUDIT_REPORT_VERSIONS.
    """
    if (
        report is None
        or not isinstance(report, AuditReport)
        or report.schema_version != "1.2-draft"
        or "1.2" in FROZEN_AUDIT_REPORT_VERSIONS
    ):
        return report
    try:
        payload = report.model_dump(mode="python")
        payload["schema_version"] = "1.1"
        return AuditReportV11.model_validate(payload)
    except Exception:  # noqa: BLE001
        return report


def _run_pure_yasa_phase(
    settings: Settings,
    sample_dir: Path,
    *,
    default_rule_file: Path,
    profile: LanguageProfile,
    include_subdirs: Sequence[str],
    command_builder: CommandBuilder | None,
    skip_binary_check: bool,
    yasa_version_override: str | None,
) -> AuditReportV1:
    runner = YasaPythonRunner(settings)
    scan_res = runner.run_scan(
        sample_dir,
        rule_paths=[default_rule_file],
        include_subdirs=include_subdirs or None,
        profile=profile,
        command_builder=command_builder,
        skip_binary_check=skip_binary_check,
        yasa_version_override=yasa_version_override,
    )
    diag = scan_res.diagnostics
    v1_findings = [
        NormalizedFindingV1(**f.model_dump(exclude={"sink_rule"})) for f in scan_res.findings
    ]
    return AuditReportV1(
        schema_version="1.0",
        run_id=uuid.uuid4().hex[:16],
        created_at=datetime.now(UTC),
        app_version=__version__,
        yasa_version=diag.yasa_version,
        target_repo_name=sample_dir.name,
        repo_fingerprint=scan_res.repo_fingerprint,
        config_fingerprint=settings.config_fingerprint(),
        rule_manifest=scan_res.rule_manifest,
        playbook_hashes={},
        run_status=diag.run_status,
        scan_diagnostics=diag,
        findings=v1_findings,
        slices_summary=[],
        verdicts=[],
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=0,
            llm_calls_limit=0,
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )


def _run_single_pass_llm_phase(
    settings: Settings,
    gateway: TieredModelGateway,
    ledger: RunBudgetLedger,
    case: CvePairCase,
    sample_dir: Path,
    *,
    phase: Literal["pre", "post"],
    dataset_fingerprint: str,
    offline: bool = False,
) -> AuditReportV1:
    target_path = (sample_dir / case.target_file).resolve(strict=False)
    if not target_path.is_relative_to(sample_dir.resolve()) or not target_path.is_file():
        diag = ScanDiagnostics(
            run_status="INVALID_OUTPUT",
            yasa_exit_code=None,
            yasa_version=None,
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures={},
            files_scanned=0,
            entrypoints_count=None,
            sources_count=None,
            sinks_count=None,
            mem_limit_env_mb=settings.yasa_mem_limit_delta_mb,
            timeout_seconds=settings.yasa_timeout_seconds,
            timed_out=False,
            log_excerpt="",
            warnings=[f"Target file not found in sample: {case.target_file}"],
        )
        return AuditReportV1(
            schema_version="1.0",
            run_id=uuid.uuid4().hex[:16],
            created_at=datetime.now(UTC),
            app_version=__version__,
            yasa_version=None,
            target_repo_name=sample_dir.name,
            repo_fingerprint=None,
            config_fingerprint=settings.config_fingerprint(),
            rule_manifest=None,
            playbook_hashes={},
            run_status="INVALID_OUTPUT",
            scan_diagnostics=diag,
            findings=[],
            slices_summary=[],
            verdicts=[],
            telemetry=RunTelemetry(
                stage_timings_ms={},
                llm_calls_used=0,
                llm_calls_limit=settings.max_llm_calls,
                tokens_by_tier={"fast": 0, "strong": 0},
                usage_status="none",
                cache_hits=0,
                cache_misses=0,
                hallucination_rejected_count=0,
                budget_tripped=ledger.budget_tripped,
            ),
        )

    source_text = target_path.read_bytes().decode("utf-8", errors="replace")[
        : settings.slice_max_chars
    ]
    finding_id = compute_finding_id(
        case.target_file, "<single_pass>", case.target_file, case.target_lines[0], case.cwe_tag
    )
    synthetic_finding = NormalizedFinding(
        finding_id=finding_id,
        checker_id="single_pass_llm",
        rule_name=case.cwe_tag,
        cwe_tag=case.cwe_tag,
        entrypoint_file=case.target_file,
        entrypoint_func="<single_pass>",
        entrypoint_attr="single_pass_llm",
        sink_file=case.target_file,
        sink_line=case.target_lines[0],
        hops=[
            TraceHop(
                file_path=case.target_file,
                start_line=case.target_lines[0],
                end_line=case.target_lines[1],
                snippet="",
                role="SINK",
            )
        ],
    )

    cur = ledger.cursor()
    prompt = (
        f"Defensive single-pass static review for {case.cwe_tag} in {case.target_file}.\n"
        f"Return JSON with fields: vulnerable (bool), confidence (0..1), summary, line, symbol.\n\n"
        f"{source_text}"
    )
    cache_ctx = CacheContext(
        repo_fingerprint=f"{dataset_fingerprint}:{case.case_id}:{phase}",
        rule_bundle_hash="single_pass_llm",
        finding_id=finding_id,
        stage="SINGLE_PASS",
        playbook_hash="single_pass_v1",
        schema_version="1.0",
    )

    run_status: RunStatus = "COMPLETED"
    verdict: AuditVerdict
    if offline or gateway.offline:
        run_status = "PARTIAL"
        verdict = AuditVerdict(
            finding_id=finding_id,
            status="BUDGET_SKIPPED",
            error_reason="Offline mode: external LLM calls skipped",
            evidence=[],
            checklist=[],
            verification_status="NOT_APPLICABLE",
        )
    elif settings.max_llm_calls == 0 or settings.max_total_tokens == 0 or ledger.budget_tripped:
        run_status = "PARTIAL"
        verdict = AuditVerdict(
            finding_id=finding_id,
            status="BUDGET_SKIPPED",
            error_reason="Budget limit zero or already tripped",
            evidence=[],
            checklist=[],
            verification_status="NOT_APPLICABLE",
        )
    else:
        try:
            resp = gateway.call_structured(
                "strong",
                prompt,
                _SinglePassResponse,
                cache_context=cache_ctx,
                temperature=0.0,
            )
            if resp.data.vulnerable:
                raw_citation = EvidenceCitation(
                    file_path=case.target_file,
                    start_line=resp.data.line,
                    end_line=resp.data.line,
                    symbol_or_quote=resp.data.symbol,
                    reason=resp.data.summary,
                    verified=False,
                )
                ver_res = EvidenceVerifier(line_tolerance=2).verify(
                    [raw_citation],
                    root_dir=sample_dir,
                    allowed_files={case.target_file},
                    require_non_empty=True,
                )
                if ver_res.passed:
                    verdict = AuditVerdict(
                        finding_id=finding_id,
                        status="HIGH_CONFIDENCE",
                        confidence=resp.data.confidence,
                        falsification_summary=resp.data.summary,
                        remediation_suggestion="Apply input validation or safe API alternative.",
                        model_used=resp.model_used,
                        evidence=ver_res.citations,
                        checklist=[],
                        verification_status="PASSED",
                        hallucination_rejected=False,
                        cache_hit=resp.cache_hit,
                    )
                else:
                    verdict = AuditVerdict(
                        finding_id=finding_id,
                        status="NEEDS_REVIEW_UNVERIFIED",
                        confidence=resp.data.confidence,
                        falsification_summary=resp.data.summary,
                        remediation_suggestion="Apply input validation or safe API alternative.",
                        model_used=resp.model_used,
                        error_reason="; ".join(ver_res.failures),
                        evidence=ver_res.citations,
                        checklist=[],
                        verification_status="FAILED",
                        hallucination_rejected=True,
                        cache_hit=resp.cache_hit,
                    )
            else:
                verdict = AuditVerdict(
                    finding_id=finding_id,
                    status="FALSE_POSITIVE",
                    confidence=resp.data.confidence,
                    falsification_summary=resp.data.summary,
                    remediation_suggestion=None,
                    model_used=resp.model_used,
                    evidence=[],
                    checklist=[],
                    verification_status="PASSED",
                    hallucination_rejected=False,
                    cache_hit=resp.cache_hit,
                )
        except BudgetExceededError as exc:
            run_status = "PARTIAL"
            verdict = AuditVerdict(
                finding_id=finding_id,
                status="BUDGET_SKIPPED",
                error_reason=str(exc) or "Budget exceeded",
                evidence=[],
                checklist=[],
                verification_status="NOT_APPLICABLE",
            )
        except (SchemaValidationFailedError, ModelGatewayError) as exc:
            run_status = "PARTIAL"
            verdict = AuditVerdict(
                finding_id=finding_id,
                status="LLM_ERROR",
                error_reason=f"Single-pass LLM failed: {exc}",
                evidence=[],
                checklist=[],
                verification_status="NOT_APPLICABLE",
            )

    used = ledger.slice_since(cur)
    diag = ScanDiagnostics(
        run_status="COMPLETED",
        yasa_exit_code=0,
        yasa_version=None,
        excluded_dirs=[],
        skipped_symlinks={},
        parse_failures={},
        files_scanned=1,
        entrypoints_count=None,
        sources_count=None,
        sinks_count=None,
        mem_limit_env_mb=settings.yasa_mem_limit_delta_mb,
        timeout_seconds=settings.yasa_timeout_seconds,
        timed_out=False,
        log_excerpt="",
        warnings=[],
    )
    return AuditReportV1(
        schema_version="1.0",
        run_id=uuid.uuid4().hex[:16],
        created_at=datetime.now(UTC),
        app_version=__version__,
        yasa_version=None,
        target_repo_name=sample_dir.name,
        repo_fingerprint=None,
        config_fingerprint=settings.config_fingerprint(),
        rule_manifest=None,
        playbook_hashes={},
        run_status=run_status,
        scan_diagnostics=diag,
        findings=[NormalizedFindingV1(**synthetic_finding.model_dump(exclude={"sink_rule"}))],
        slices_summary=[],
        verdicts=[AuditVerdictV1(**verdict.model_dump(exclude={"investigation_trace"}))],
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=used.llm_calls_used,
            llm_calls_limit=settings.max_llm_calls,
            tokens_by_tier=used.tokens_by_tier,
            usage_status=used.usage_status,
            cache_hits=used.cache_hits,
            cache_misses=used.cache_misses,
            hallucination_rejected_count=0,
            budget_tripped=ledger.budget_tripped,
        ),
    )


def evaluate_baseline(
    baseline: BaselineKind,
    benchmark: LoadedBenchmark,
    audit_settings: Settings,
    *,
    gateway: TieredModelGateway,
    ledger: RunBudgetLedger,
    rule_paths: Sequence[str | Path] | None = None,
    playbook_paths: dict[str, str | Path] | None = None,
    base_dir: Path | None = None,
    offline: bool = False,
    skip_prefilter: bool = False,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
    git_bin: str | None = None,
    runtime_options: RuntimeOptions = DEFAULT_OPTIONS,
    response_version: str | None = None,
) -> BaselineEvaluation:
    """Evaluate one baseline across all train and holdout cases using a shared gateway ledger."""
    diagnostics = enabled()
    start = ledger.cursor() if diagnostics else None
    reads = dict(physical_reads=0, bytes_read=0, read_hits=0, observation_hits=0)

    def count_read(kind: str, value: int) -> None:
        reads[kind] += value

    snapshots = []
    workload = (
        combined_sha256(benchmark.manifest.model_dump(mode="json"), response_version)
        if diagnostics
        else None
    )
    eff_playbooks = playbook_paths or DEFAULT_PLAYBOOK_RELATIVE_PATHS
    case_profiles: dict[str, LanguageProfile] = {
        c.case_id: resolve_eval_case_profile(c, global_language=audit_settings.language)
        for c in benchmark.manifest.cases
    }
    active_languages: set[ResolvedLanguage] = {p.name for p in case_profiles.values()}

    rule_hash: str | None = None
    pb_hashes: dict[str, str] = {}
    default_rule_tmp: tempfile.TemporaryDirectory[str] | None = None
    default_rule_files: dict[ResolvedLanguage, Path] = {}
    rules_by_lang: dict[ResolvedLanguage, list[Path | str]] = {}

    if baseline == "pure_yasa_default":
        default_rule_tmp = tempfile.TemporaryDirectory(prefix="yasa_default_rule_")
        py_default = Path(default_rule_tmp.name) / "default_rule_python.json"
        py_default.write_text(json.dumps(_PURE_YASA_DEFAULT_RULES, indent=2), encoding="utf-8")
        js_default = Path(default_rule_tmp.name) / "default_rule_js.json"
        js_default.write_text(json.dumps(_PURE_YASA_DEFAULT_JS_RULES, indent=2), encoding="utf-8")
        default_rule_files = {"python": py_default, "javascript": js_default}
        langs_sorted = sorted(active_languages) or ["python"]
        if len(langs_sorted) == 1:
            rule_hash = load_rule_bundle(
                [default_rule_files[langs_sorted[0]]]
            ).manifest.rule_bundle_hash
        else:
            rule_hash = combined_sha256(
                *(
                    f"{lang}:{load_rule_bundle([default_rule_files[lang]]).manifest.rule_bundle_hash}"
                    for lang in langs_sorted
                )
            )
    elif baseline in _RULE_DRIVEN_BASELINES:
        rules_by_lang, rule_hash = _bucket_rules_by_language(
            rule_paths,
            base_dir=base_dir,
            active_languages=active_languages,
        )
        pb_hashes = load_playbooks(eff_playbooks, base_dir=base_dir).hashes

    # Enforce strict per-baseline mode isolation (Channel B disabled on benchmark baselines)
    mode_updates: dict[str, object] = {"sink_fallback_mode": "off"}
    if baseline == "yasa_single_shot":
        mode_updates["audit_mode"] = "single_shot"
        mode_updates["enable_fast_locator"] = False
    elif baseline == "yasa_agent_round_0":
        mode_updates["audit_mode"] = "agent"
        mode_updates["enable_fast_locator"] = False
    elif baseline == "yasa_agent_locator":
        mode_updates["audit_mode"] = "agent"
        mode_updates["enable_fast_locator"] = True
    elif baseline == "yasa_agent_round_n":
        mode_updates["audit_mode"] = "agent"

    eval_audit_settings = audit_settings.model_copy(update=mode_updates)
    case_reports: dict[str, CaseReports] = {}
    outcomes: list[CaseEvalOutcome] = []
    train_slices: list[UsageSlice] = []
    holdout_slices: list[UsageSlice] = []
    detected_yasa_version: str | None = yasa_version_override
    warnings: list[str] = []

    zero_budget = audit_settings.max_llm_calls == 0 or audit_settings.max_total_tokens == 0
    effective_offline_llm = offline or zero_budget

    try:
        for case in benchmark.manifest.cases:
            cur = ledger.cursor()
            pre_report: AnyAuditReport | None = None
            post_report: AnyAuditReport | None = None
            extra_notes: list[str] = []
            case_profile = case_profiles[case.case_id]

            try:
                with export_case_snapshots(
                    case,
                    manifest_dir=benchmark.manifest_dir,
                    offline=True,
                    git_bin=git_bin,
                ) as snap:
                    extra_notes.extend(snap.warnings)
                    if diagnostics:
                        snapshots.append(
                            combined_sha256(
                                case.case_id,
                                compute_directory_fingerprint(snap.pre_dir),
                                compute_directory_fingerprint(snap.post_dir),
                            )
                        )
                    if baseline == "pure_yasa_default":
                        default_rule_file = default_rule_files[case_profile.name]
                        pre_report = _run_pure_yasa_phase(
                            audit_settings,
                            snap.pre_dir,
                            default_rule_file=default_rule_file,
                            profile=case_profile,
                            include_subdirs=case.include_subdirs,
                            command_builder=command_builder,
                            skip_binary_check=skip_binary_check,
                            yasa_version_override=yasa_version_override,
                        )
                        post_report = _run_pure_yasa_phase(
                            audit_settings,
                            snap.post_dir,
                            default_rule_file=default_rule_file,
                            profile=case_profile,
                            include_subdirs=case.include_subdirs,
                            command_builder=command_builder,
                            skip_binary_check=skip_binary_check,
                            yasa_version_override=yasa_version_override,
                        )
                    elif baseline == "single_pass_llm":
                        pre_report = _run_single_pass_llm_phase(
                            audit_settings,
                            gateway,
                            ledger,
                            case,
                            snap.pre_dir,
                            phase="pre",
                            dataset_fingerprint=benchmark.dataset_fingerprint,
                            offline=effective_offline_llm,
                        )
                        post_report = _run_single_pass_llm_phase(
                            audit_settings,
                            gateway,
                            ledger,
                            case,
                            snap.post_dir,
                            phase="post",
                            dataset_fingerprint=benchmark.dataset_fingerprint,
                            offline=effective_offline_llm,
                        )
                    else:
                        case_settings = eval_audit_settings.model_copy(
                            update={"language": case_profile.name}
                        )
                        case_pipeline = AuditPipeline(
                            case_settings,
                            gateway=gateway,
                            read_counter=count_read if diagnostics else None,
                            runtime_options=runtime_options,
                        )
                        case_rules = rules_by_lang[case_profile.name]
                        pre_report = _project_for_eval_scoring(
                            case_pipeline.run(
                                snap.pre_dir,
                                rule_paths=case_rules,
                                playbook_paths=eff_playbooks,
                                base_dir=base_dir,
                                include_subdirs=case.include_subdirs or None,
                                skip_prefilter=skip_prefilter,
                                offline=effective_offline_llm,
                                command_builder=command_builder,
                                skip_binary_check=skip_binary_check,
                                yasa_version_override=yasa_version_override,
                            )
                        )
                        post_report = _project_for_eval_scoring(
                            case_pipeline.run(
                                snap.post_dir,
                                rule_paths=case_rules,
                                playbook_paths=eff_playbooks,
                                base_dir=base_dir,
                                include_subdirs=case.include_subdirs or None,
                                skip_prefilter=skip_prefilter,
                                offline=effective_offline_llm,
                                command_builder=command_builder,
                                skip_binary_check=skip_binary_check,
                                yasa_version_override=yasa_version_override,
                            )
                        )
            except DatasetConfigError as exc:
                extra_notes.append(f"Snapshot export failed: {exc}")
                warnings.append(f"{case.case_id}: {exc}")

            for rep in (pre_report, post_report):
                if rep is not None and rep.yasa_version and detected_yasa_version is None:
                    detected_yasa_version = rep.yasa_version

            used = ledger.slice_since(cur)
            outcome = score_case_pair(
                case,
                pre_report=pre_report,
                post_report=post_report,
                line_tolerance=benchmark.manifest.line_tolerance,
                use_verdicts=(baseline != "pure_yasa_default"),
                tokens_used=used.total_tokens,
                cache_hits=used.cache_hits,
                extra_notes=extra_notes,
            ).model_copy(update={"language": case.language})
            outcomes.append(outcome)
            case_reports[case.case_id] = CaseReports(
                case=case,
                pre_report=pre_report,
                post_report=post_report,
                outcome=outcome,
                usage=used,
            )
            if case.split == "train":
                train_slices.append(used)
            else:
                holdout_slices.append(used)
    finally:
        if default_rule_tmp is not None:
            default_rule_tmp.cleanup()

    train_usage = combine_usage_slices(train_slices)
    holdout_usage = combine_usage_slices(holdout_slices)
    overall_usage = combine_usage_slices([train_usage, holdout_usage])

    train_outcomes = [o for o in outcomes if o.split == "train"]
    holdout_outcomes = [o for o in outcomes if o.split == "holdout"]

    train_metrics = aggregate_split_metrics(
        train_outcomes,
        tokens_by_tier=train_usage.tokens_by_tier,
        usage_status=train_usage.usage_status,
        cache_hits=train_usage.cache_hits,
        cache_misses=train_usage.cache_misses,
        llm_calls_used=train_usage.llm_calls_used,
    )
    holdout_metrics = aggregate_split_metrics(
        holdout_outcomes,
        tokens_by_tier=holdout_usage.tokens_by_tier,
        usage_status=holdout_usage.usage_status,
        cache_hits=holdout_usage.cache_hits,
        cache_misses=holdout_usage.cache_misses,
        llm_calls_used=holdout_usage.llm_calls_used,
    )
    overall_metrics = aggregate_split_metrics(
        outcomes,
        tokens_by_tier=overall_usage.tokens_by_tier,
        usage_status=overall_usage.usage_status,
        cache_hits=overall_usage.cache_hits,
        cache_misses=overall_usage.cache_misses,
        llm_calls_used=overall_usage.llm_calls_used,
    )

    result = BaselineResult(
        baseline=baseline,
        rule_bundle_hash=rule_hash,
        playbook_hashes=pb_hashes,
        train=train_metrics,
        holdout=holdout_metrics,
        overall=overall_metrics,
        case_outcomes=outcomes,
        total_tokens=overall_usage.total_tokens,
        llm_calls_used=overall_usage.llm_calls_used,
        tokens_by_tier=overall_usage.tokens_by_tier,
        usage_status=overall_usage.usage_status,
        cache_hits=overall_usage.cache_hits,
        cache_misses=overall_usage.cache_misses,
    )
    if start is not None:
        used = ledger.slice_since(start)
        public = eval_audit_settings.redacted_dict()
        for key in ("strong", "fast", "cache_path", "yaml_path", "yasa_path", "uast4py_path"):
            public.pop(key, None)
        routes = [
            (tier, gateway.endpoint_identity(ep), ep.reasoning_effort)
            for tier in ("strong", "fast")
            for ep in gateway.routes_for_tier(tier)
        ]
        models = sorted(
            {
                v.model_used
                for reports in case_reports.values()
                for report in (reports.pre_report, reports.post_report)
                if report
                for v in report.verdicts
                if v.model_used
            }
        )
        emit(
            "comparisons",
            baseline=baseline,
            workload_hash=combined_sha256(workload, snapshots),
            config_hash=combined_sha256(
                public,
                rule_hash,
                pb_hashes,
                _policy_version_hash(),
                effective_offline_llm,
                skip_prefilter,
                gateway.effective_output_limit(),
            ),
            routes_hash=combined_sha256(routes, models)
            if routes and baseline != "pure_yasa_default"
            else None,
            layout=runtime_options.layout,
            reuse=runtime_options.reuse,
            notes=runtime_options.notes,
            cache_state="unknown",
            usage_status=used.usage_status,
            requests=used.llm_calls_used,
            retries=used.retries,
            result_hits=used.cache_hits,
            result_misses=used.cache_misses,
            known_cache_requests=used.known_cache_requests,
            cached_tokens=used.cached_tokens,
            **reads,
        )
    return BaselineEvaluation(
        result=result,
        case_reports=case_reports,
        yasa_version=detected_yasa_version,
        warnings=warnings,
    )


def run_benchmark_evaluation(
    benchmark: LoadedBenchmark,
    exp_settings: ExperimentSettings,
    *,
    baselines: Sequence[BaselineKind] = ("pure_yasa_default", "yasa_agent_round_0"),
    round_n_rule_paths: Sequence[str | Path] | None = None,
    round_n_playbook_paths: dict[str, str | Path] | None = None,
    base_dir: Path | None = None,
    offline: bool = False,
    skip_prefilter: bool = False,
    transport: httpx.BaseTransport | None = None,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
    git_bin: str | None = None,
    runtime_options: RuntimeOptions = DEFAULT_OPTIONS,
    response_version: str | None = None,
) -> EvalReport:
    """Run selected baselines under ONE shared TieredModelGateway & BudgetTracker."""
    if len(set(baselines)) != len(baselines):
        raise ValueError("Duplicate baseline names are not allowed")
    run_id = uuid.uuid4().hex[:16]
    created_at = datetime.now(UTC)
    audit_settings = exp_settings.audit_settings_for_budget(
        exp_settings.eval_max_llm_calls,
        exp_settings.eval_max_total_tokens,
    )

    with TieredModelGateway(
        audit_settings,
        transport=transport,
        sleep=lambda _: None,
        offline=offline,
    ) as gateway:
        ledger = RunBudgetLedger(gateway)
        start_cursor = ledger.cursor()
        results: list[BaselineResult] = []
        all_warnings: list[str] = []
        yasa_version = yasa_version_override

        if (
            "yasa_agent_round_n" in baselines
            and "yasa_agent_round_0" in baselines
            and round_n_rule_paths is None
            and round_n_playbook_paths is None
        ):
            all_warnings.append(
                "yasa_agent_round_n invoked without distinct round_n_rule_paths/"
                "round_n_playbook_paths; reusing Round 0 artifacts."
            )

        for baseline in baselines:
            r_paths = round_n_rule_paths if baseline == "yasa_agent_round_n" else None
            p_paths = round_n_playbook_paths if baseline == "yasa_agent_round_n" else None
            ev = evaluate_baseline(
                baseline,
                benchmark,
                audit_settings,
                runtime_options=runtime_options,
                response_version=response_version,
                gateway=gateway,
                ledger=ledger,
                rule_paths=r_paths,
                playbook_paths=p_paths,
                base_dir=base_dir,
                offline=offline,
                skip_prefilter=skip_prefilter,
                command_builder=command_builder,
                skip_binary_check=skip_binary_check,
                yasa_version_override=yasa_version_override,
                git_bin=git_bin,
            )
            results.append(ev.result)
            all_warnings.extend(ev.warnings)
            if ev.yasa_version and yasa_version is None:
                yasa_version = ev.yasa_version

        total_usage = ledger.slice_since(start_cursor)
        for warning in ledger.overrun_warnings:
            if warning not in all_warnings:
                all_warnings.append(warning)
        any_error = any(b.overall.eval_error_count > 0 for b in results)
        any_skipped = any(b.overall.budget_skipped_count > 0 for b in results)
        run_status: ExperimentRunStatus = (
            "PARTIAL" if (ledger.budget_tripped or any_error or any_skipped) else "COMPLETED"
        )

    return EvalReport(
        schema_version="1.1",
        run_id=run_id,
        created_at=created_at,
        app_version=__version__,
        yasa_version=yasa_version,
        dataset_name=benchmark.manifest.dataset_name,
        dataset_fingerprint=benchmark.dataset_fingerprint,
        config_fingerprint=exp_settings.config_fingerprint(),
        run_status=run_status,
        baselines=results,
        total_tokens=total_usage.total_tokens,
        total_llm_calls=total_usage.llm_calls_used,
        tokens_by_tier=total_usage.tokens_by_tier,
        usage_status=total_usage.usage_status,
        cache_hits=total_usage.cache_hits,
        cache_misses=total_usage.cache_misses,
        warnings=all_warnings,
    )
