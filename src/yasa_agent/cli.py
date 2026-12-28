"""Command-line entry point for YASA-Agent (doctor & audit)."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

import httpx
import typer
from pydantic import ValidationError

from . import __version__
from .artifacts import (
    DEFAULT_PLAYBOOK_RELATIVE_PATHS,
    ArtifactValidationError,
    default_rule_path_for_language,
    load_playbooks,
    load_rule_bundle,
)
from .config import Endpoint, Settings, load_config, load_doctor_config
from .eval.baselines import run_benchmark_evaluation
from .eval.config import load_experiment_config
from .eval.dataset import DatasetConfigError, load_benchmark_manifest
from .eval.models import (
    BaselineKind,
    EvalReport,
    EvolutionRunReport,
    ExperimentRunStatus,
)
from .eval.reporting import write_eval_reports, write_evolution_reports
from .gateway import TieredModelGateway
from .languages import resolve_language_profile
from .models import AuditReport, RunStatus
from .pipeline import AuditPipeline
from .report import (
    DisclosureConfigError,
    DisclosurePackageResult,
    ReportWriteError,
    package_disclosure_bundle,
    write_reports,
)
from .rsi.attribution import HoldoutLeakageError
from .rsi.engine import PatchProposerFn, run_controlled_evolution
from .runner import CommandBuilder, YasaPythonRunner, redact_log_text, validate_output_dir
from .security import RedactionError, Redactor, extract_endpoint_secrets

app = typer.Typer(
    help="YASA-Agent: defensive Python static security auditing CLI (Linux/WSL2).",
    add_completion=False,
    no_args_is_help=True,
)


def default_asset_base_dir() -> Path:
    """Locate repository root containing artifacts/ when running from source or worktree."""
    cwd = Path.cwd()
    if (cwd / "artifacts").is_dir():
        return cwd
    pkg_repo = Path(__file__).resolve().parent.parent.parent
    if (pkg_repo / "artifacts").is_dir():
        return pkg_repo
    return cwd


def collect_secrets(settings: Settings) -> list[str]:
    secrets, _fields = extract_endpoint_secrets([*settings.fast, *settings.strong])
    return list(secrets)


def scrub_terminal_text(text: str, settings: Settings | None = None) -> str:
    cleaned = redact_log_text(text)
    if settings is not None:
        redactor = Redactor([*settings.fast, *settings.strong])
        cleaned = redactor.text(cleaned)
    return cleaned


def exit_code_for_status(run_status: RunStatus | ExperimentRunStatus) -> int:
    if run_status == "COMPLETED":
        return 0
    if run_status == "CONFIG_ERROR":
        return 2
    if run_status in {"ENGINE_ERROR", "TIMED_OUT", "INVALID_OUTPUT"}:
        return 3
    if run_status == "PARTIAL":
        return 4
    return 1


def execute_doctor(
    *,
    config_path: Path | None = None,
    rule_paths: Sequence[Path] | None = None,
    base_dir: Path | None = None,
    offline: bool = False,
    check_api: bool = False,
    transport: httpx.BaseTransport | None = None,
    cli_overrides: dict[str, object] | None = None,
) -> tuple[int, list[str]]:
    """Run environment and configuration diagnostics, returning (exit_code, redacted_lines)."""
    lines: list[str] = []
    if offline and check_api:
        return 2, ["FAIL [args] --offline and --check-api cannot be used together."]

    try:
        settings = load_doctor_config(config_path, cli=cli_overrides)
    except (ValueError, ValidationError, OSError) as exc:
        return 2, [f"FAIL [config] {scrub_terminal_text(str(exc))}"]

    failed = False
    resolved_base = base_dir or default_asset_base_dir()

    # 1. Platform check
    if sys.platform == "linux":
        lines.append("OK   [platform] Linux/WSL2 runtime detected")
    else:
        failed = True
        lines.append(f"FAIL [platform] Unsupported OS '{sys.platform}'; Linux/WSL2 is required")

    # 2. YASA (& optional uast4py for Python) binary + isolated cwd version probe
    profile, _ = resolve_language_profile(settings.language)
    runner = YasaPythonRunner(settings)
    version, bin_errors = runner.probe_version(profile=profile)
    if bin_errors:
        failed = True
        for err in bin_errors:
            lines.append(f"FAIL [engine] {scrub_terminal_text(err, settings)}")
    else:
        uast_note = (
            "and uast4py executable"
            if profile.requires_uast4py
            else "(JS/TS mode, no uast4py needed)"
        )
        lines.append(f"OK   [engine] yasa ({version}) {uast_note}")

    # 3. Rule bundle & playbooks check
    eff_rules = list(rule_paths) if rule_paths else [default_rule_path_for_language(profile.name)]
    try:
        rule_bundle = load_rule_bundle(eff_rules, base_dir=resolved_base)
        lines.append(
            f"OK   [rules] Loaded {len(rule_bundle.manifest.rule_files)} rule file(s) "
            f"(sha256:{rule_bundle.manifest.rule_bundle_hash[:12]})"
        )
    except ArtifactValidationError as exc:
        failed = True
        lines.append(f"FAIL [rules] {scrub_terminal_text(str(exc), settings)}")

    try:
        playbooks = load_playbooks(DEFAULT_PLAYBOOK_RELATIVE_PATHS, base_dir=resolved_base)
        lines.append(f"OK   [playbooks] Loaded stages: {', '.join(sorted(playbooks.hashes))}")
    except ArtifactValidationError as exc:
        failed = True
        lines.append(f"FAIL [playbooks] {scrub_terminal_text(str(exc), settings)}")

    # 4. API configuration & optional active probe
    lines.append(
        f"OK   [config] fingerprint={settings.config_fingerprint()[:12]} "
        f"fast_endpoints={len(settings.fast)} strong_endpoints={len(settings.strong)}"
    )
    if check_api:
        if failed:
            lines.append("FAIL [api] Skipped network probe because local environment checks failed")
        elif not settings.fast and not settings.strong:
            failed = True
            lines.append("FAIL [api] --check-api requested but no fast/strong endpoints configured")
        else:
            with TieredModelGateway(settings, transport=transport, sleep=lambda _: None) as gw:
                for tier in ("fast", "strong"):
                    endpoints = settings.fast if tier == "fast" else settings.strong
                    if not endpoints:
                        continue
                    results = gw.check_connectivity(tier)
                    tier_ok = any(ok for _, ok, _ in results)
                    for label, ok, detail in results:
                        prefix = "OK  " if ok else "FAIL"
                        lines.append(
                            f"{prefix} [api:{tier}] {scrub_terminal_text(label, settings)} -> "
                            f"{scrub_terminal_text(detail, settings)}"
                        )
                    if not tier_ok:
                        failed = True
    else:
        mode = "--offline" if offline else "offline-default"
        lines.append(f"OK   [api] Network probe skipped ({mode}; pass --check-api to test)")

    return (2 if failed else 0), [scrub_terminal_text(line, settings) for line in lines]


def execute_audit(
    target_path: Path,
    *,
    output_dir: Path,
    config_path: Path | None = None,
    rule_paths: Sequence[Path] | None = None,
    include_subdirs: Sequence[str] | None = None,
    base_dir: Path | None = None,
    skip_prefilter: bool = False,
    offline: bool = False,
    emit_advisories: bool = False,
    shard_by_subdir: bool = False,
    cli_overrides: dict[str, object] | None = None,
    transport: httpx.BaseTransport | None = None,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
) -> tuple[int, list[str], AuditReport | None]:
    """Run full audit pipeline and render JSON/Markdown/HTML reports."""
    try:
        settings = load_config(config_path, cli=cli_overrides)
    except (ValueError, ValidationError, OSError) as exc:
        return 2, [f"CONFIG_ERROR: {scrub_terminal_text(str(exc))}"], None

    # Pre-validate output_dir before running pipeline or writing any report.
    try:
        validate_output_dir(output_dir, target_path)
    except ValueError as exc:
        return 2, [scrub_terminal_text(f"CONFIG_ERROR: {exc}", settings)], None

    resolved_base = base_dir or default_asset_base_dir()
    secrets = collect_secrets(settings)

    gateway: TieredModelGateway | None = None
    try:
        if not offline and transport is not None:
            resolved_target = target_path.expanduser().resolve(strict=False)
            gateway = TieredModelGateway(
                settings,
                target=resolved_target,
                transport=transport,
                sleep=lambda _: None,
                offline=offline,
            )

        pipeline = AuditPipeline(settings, gateway=gateway)
        report = pipeline.run(
            target_path,
            rule_paths=list(rule_paths) if rule_paths else None,
            base_dir=resolved_base,
            include_subdirs=include_subdirs,
            output_dir=output_dir,
            skip_prefilter=skip_prefilter,
            offline=offline,
            shard_by_subdir=shard_by_subdir,
            command_builder=command_builder,
            skip_binary_check=skip_binary_check,
            yasa_version_override=yasa_version_override,
        )
    except RedactionError:
        return (
            1,
            ["INTERNAL_ERROR: REDACTION_FAILED during audit execution; no report was published."],
            None,
        )
    except ValueError as exc:
        return 2, [scrub_terminal_text(f"CONFIG_ERROR: {exc}", settings)], None
    except Exception as exc:  # noqa: BLE001
        return 1, [scrub_terminal_text(f"INTERNAL_ERROR: {exc}", settings)], None
    finally:
        if gateway is not None:
            gateway.close()

    high_count = sum(1 for v in report.verdicts if v.status == "HIGH_CONFIDENCE")
    fp_count = sum(1 for v in report.verdicts if v.status == "FALSE_POSITIVE")
    review_count = sum(1 for v in report.verdicts if v.status == "NEEDS_REVIEW_UNVERIFIED")
    skipped_count = sum(1 for v in report.verdicts if v.status == "BUDGET_SKIPPED")
    err_count = sum(1 for v in report.verdicts if v.status == "LLM_ERROR")
    total_tokens = sum(report.telemetry.tokens_by_tier.values())
    total_ms = sum(report.telemetry.stage_timings_ms.values())

    summary_lines = [
        f"YASA-Agent v{__version__} | run_id={report.run_id} | status={report.run_status}",
        f"Findings={len(report.findings)} | HIGH_CONFIDENCE={high_count} | "
        f"FALSE_POSITIVE={fp_count} | NEEDS_REVIEW={review_count} | "
        f"BUDGET_SKIPPED={skipped_count} | LLM_ERROR={err_count}",
        f"ParseFailures={len(report.scan_diagnostics.parse_failures)} | "
        f"Tokens={total_tokens} ({report.telemetry.usage_status}) | "
        f"CacheHits={report.telemetry.cache_hits} | ElapsedMs={total_ms}",
    ]

    try:
        rendered = write_reports(
            report,
            output_dir,
            target_dir=target_path,
            extra_secrets=secrets,
            emit_advisories=emit_advisories,
        )
    except ReportWriteError as exc:
        err_lines = [
            *summary_lines,
            f"WRITE_ERROR (original_status={report.run_status}): {exc}",
        ]
        return 5, [scrub_terminal_text(line, settings) for line in err_lines], report

    adv_suffix = f" advisories={len(rendered.advisory_paths)}" if emit_advisories else ""
    summary_lines.append(
        f"Reports: json={rendered.json_path} md={rendered.markdown_path} "
        f"html={rendered.html_path}{adv_suffix}"
    )
    code = exit_code_for_status(report.run_status)
    return code, [scrub_terminal_text(line, settings) for line in summary_lines], report


@app.command()
def doctor(
    config: Annotated[Path | None, typer.Option("--config", "-c", help="YAML 配置文件路径")] = None,
    rule: Annotated[
        list[Path] | None, typer.Option("--rule", "-r", help="规则 JSON 文件路径（可重复）")
    ] = None,
    language: Annotated[
        str | None,
        typer.Option(
            "--language",
            "-l",
            help="目标语言自检：auto（默认）/ python / javascript / typescript",
        ),
    ] = None,
    offline: Annotated[bool, typer.Option("--offline", help="强制离线模式，禁止网络探测")] = False,
    check_api: Annotated[
        bool, typer.Option("--check-api", help="显式发起模型 API 连通性探测")
    ] = False,
    fast_base_url: Annotated[
        str | None, typer.Option("--fast-base-url", help="CLI 覆盖 fast 层端点 URL")
    ] = None,
    fast_model: Annotated[
        str | None, typer.Option("--fast-model", help="CLI 覆盖 fast 层模型名称")
    ] = None,
    strong_base_url: Annotated[
        str | None, typer.Option("--strong-base-url", help="CLI 覆盖 strong 层端点 URL")
    ] = None,
    strong_model: Annotated[
        str | None, typer.Option("--strong-model", help="CLI 覆盖 strong 层模型名称")
    ] = None,
) -> None:
    """检查 Linux/WSL2 运行环境、YASA 工具链、规则资产包及可选 API 配置。"""
    cli_overrides: dict[str, object] = {}
    if language is not None:
        cli_overrides["language"] = language
    if fast_base_url is not None or fast_model is not None:
        if not fast_base_url or not fast_model:
            typer.echo(
                "FAIL [args] --fast-base-url and --fast-model must be provided together.",
                err=True,
            )
            raise typer.Exit(code=2)
        cli_overrides["fast"] = [Endpoint(base_url=fast_base_url, model=fast_model)]  # type: ignore[arg-type]
    if strong_base_url is not None or strong_model is not None:
        if not strong_base_url or not strong_model:
            typer.echo(
                "FAIL [args] --strong-base-url and --strong-model must be provided together.",
                err=True,
            )
            raise typer.Exit(code=2)
        cli_overrides["strong"] = [Endpoint(base_url=strong_base_url, model=strong_model)]  # type: ignore[arg-type]

    code, lines = execute_doctor(
        config_path=config,
        rule_paths=rule,
        offline=offline,
        check_api=check_api,
        cli_overrides=cli_overrides or None,
    )
    for line in lines:
        typer.echo(line, err=(code != 0 and line.startswith("FAIL")))
    raise typer.Exit(code=code)


@app.command()
def audit(
    target_path: Annotated[Path, typer.Argument(help="待审计的本地 Python / JS / TS 仓库目录")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="报告输出目录（必须位于目标仓库之外）")
    ] = Path("yasa-audit-report"),
    config: Annotated[Path | None, typer.Option("--config", "-c", help="YAML 配置文件路径")] = None,
    rule: Annotated[
        list[Path] | None, typer.Option("--rule", "-r", help="规则 JSON 文件路径（可重复）")
    ] = None,
    language: Annotated[
        str | None,
        typer.Option(
            "--language",
            "-l",
            help="目标语言：auto（自动识别，默认）/ python / javascript / typescript",
        ),
    ] = None,
    shard_by_subdir: Annotated[
        bool,
        typer.Option(
            "--shard-by-subdir",
            help="按一级子目录/子包独立分片运行 YASA，隔离单分片超时并汇总去重",
        ),
    ] = False,
    include: Annotated[
        list[str] | None, typer.Option("--include", "-i", help="仅扫描指定子目录（可重复）")
    ] = None,
    exclude: Annotated[
        list[str] | None, typer.Option("--exclude", "-e", help="覆盖默认排除目录名（可重复）")
    ] = None,
    timeout: Annotated[int | None, typer.Option("--timeout", help="YASA 扫描硬超时（秒）")] = None,
    mem_limit_mb: Annotated[
        int | None, typer.Option("--mem-limit-mb", help="YASA 单入口内存增量参数（MB）")
    ] = None,
    max_llm_calls: Annotated[
        int | None, typer.Option("--max-llm-calls", help="单次运行最大 LLM 调用次数")
    ] = None,
    max_total_tokens: Annotated[
        int | None, typer.Option("--max-total-tokens", help="单次运行最大 Token 预算")
    ] = None,
    cache_path: Annotated[
        Path | None, typer.Option("--cache-path", help="SQLite 缓存路径（必须在目标仓库之外）")
    ] = None,
    audit_mode: Annotated[
        str | None,
        typer.Option("--audit-mode", help="审计模式：agent（默认有界取证）或 single_shot"),
    ] = None,
    critic_max_steps: Annotated[
        int | None, typer.Option("--critic-max-steps", help="单条告警 Agent 最大决策步数（默认 8）")
    ] = None,
    max_tools_per_turn: Annotated[
        int | None,
        typer.Option("--max-tools-per-turn", help="单轮只读工具并行上限（1..16，默认 8）"),
    ] = None,
    enable_locator: Annotated[
        bool | None,
        typer.Option(
            "--enable-locator/--no-locator",
            help="是否启用 fast 档位分层语义定位工具 locate_code_context（缺省遵循配置）",
        ),
    ] = None,
    locator_max_steps: Annotated[
        int | None,
        typer.Option("--locator-max-steps", help="分层定位子循环最大步数（1..6，默认 4）"),
    ] = None,
    sink_fallback: Annotated[
        str | None,
        typer.Option(
            "--sink-fallback",
            help="Channel B 0-Token Sink 兜底策略：timeout_only（默认）/ auto / always / off",
        ),
    ] = None,
    max_fallback_candidates: Annotated[
        int | None,
        typer.Option("--max-fallback-candidates", help="Channel B 最大兜底候选数（1..50）"),
    ] = None,
    emit_advisories: Annotated[
        bool,
        typer.Option(
            "--emit-advisories",
            help="显式启用：仅为验真通过且无历史幻觉的高置信告警导出社区防御性草稿（默认关闭）",
        ),
    ] = False,
    skip_prefilter: Annotated[
        bool, typer.Option("--skip-prefilter", help="跳过 fast 初筛阶段直接进入 strong 反证")
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="离线扫描模式（跳过外部 LLM 请求）")
    ] = False,
) -> None:
    """对本地 Python 仓库执行防御性静态安全审计并导出 JSON / Markdown / 静态 HTML 报告。"""
    cli_overrides: dict[str, object] = {}
    if language is not None:
        cli_overrides["language"] = language
    if exclude is not None:
        cli_overrides["excluded_dirs"] = tuple(exclude)
    if timeout is not None:
        cli_overrides["yasa_timeout_seconds"] = timeout
    if mem_limit_mb is not None:
        cli_overrides["yasa_mem_limit_delta_mb"] = mem_limit_mb
    if max_llm_calls is not None:
        cli_overrides["max_llm_calls"] = max_llm_calls
    if max_total_tokens is not None:
        cli_overrides["max_total_tokens"] = max_total_tokens
    if cache_path is not None:
        cli_overrides["cache_path"] = cache_path
    if audit_mode is not None:
        cli_overrides["audit_mode"] = audit_mode
    if critic_max_steps is not None:
        cli_overrides["critic_max_steps"] = critic_max_steps
    if max_tools_per_turn is not None:
        cli_overrides["max_readonly_calls_per_turn"] = max_tools_per_turn
    if enable_locator is not None:
        cli_overrides["enable_fast_locator"] = enable_locator
    if locator_max_steps is not None:
        cli_overrides["locator_max_steps"] = locator_max_steps
    if sink_fallback is not None:
        cli_overrides["sink_fallback_mode"] = sink_fallback
    if max_fallback_candidates is not None:
        cli_overrides["max_fallback_candidates"] = max_fallback_candidates

    code, lines, _ = execute_audit(
        target_path,
        output_dir=output,
        config_path=config,
        rule_paths=rule,
        include_subdirs=include,
        skip_prefilter=skip_prefilter,
        offline=offline,
        emit_advisories=emit_advisories,
        shard_by_subdir=shard_by_subdir,
        cli_overrides=cli_overrides,
    )
    for line in lines:
        is_err = code != 0 and (
            line.startswith("CONFIG_ERROR")
            or line.startswith("WRITE_ERROR")
            or line.startswith("INTERNAL_ERROR")
        )
        typer.echo(line, err=is_err)
    raise typer.Exit(code=code)


def _check_experiment_output_boundary(
    output_dir: Path,
    *,
    base_dir: Path,
    manifest_dir: Path | None = None,
) -> None:
    resolved_out = output_dir.expanduser().resolve(strict=False)
    artifacts_root = (base_dir.expanduser().resolve(strict=False) / "artifacts").resolve(
        strict=False
    )
    if resolved_out == artifacts_root or resolved_out.is_relative_to(artifacts_root):
        raise ValueError("output_dir must be outside mutable artifacts/")
    if manifest_dir is not None:
        resolved_manifest_dir = manifest_dir.expanduser().resolve(strict=False)
        if resolved_out == resolved_manifest_dir or resolved_out.is_relative_to(
            resolved_manifest_dir
        ):
            raise ValueError("output_dir must be outside the benchmark dataset directory")


def execute_eval(
    dataset_path: Path,
    *,
    output_dir: Path,
    config_path: Path | None = None,
    baselines: Sequence[BaselineKind] = ("pure_yasa_default", "yasa_agent_round_0"),
    round_n_rule_paths: Sequence[Path] | None = None,
    base_dir: Path | None = None,
    offline: bool = False,
    skip_prefilter: bool = False,
    cli_overrides: dict[str, object] | None = None,
    transport: httpx.BaseTransport | None = None,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
    git_bin: str | None = None,
) -> tuple[int, list[str], EvalReport | None]:
    """Run CVE-pair benchmark evaluation and export eval_report.{json,md,html}."""
    try:
        exp_settings = load_experiment_config(config_path, cli=cli_overrides)
    except (ValueError, ValidationError, OSError) as exc:
        return 2, [f"CONFIG_ERROR: {redact_log_text(str(exc))}"], None

    resolved_base = base_dir or default_asset_base_dir()
    secrets = collect_secrets(exp_settings.audit)

    try:
        benchmark = load_benchmark_manifest(dataset_path)
        _check_experiment_output_boundary(
            output_dir, base_dir=resolved_base, manifest_dir=benchmark.manifest_dir
        )
    except (DatasetConfigError, ValueError) as exc:
        return 2, [scrub_terminal_text(f"CONFIG_ERROR: {exc}", exp_settings.audit)], None

    try:
        report = run_benchmark_evaluation(
            benchmark,
            exp_settings,
            baselines=baselines,
            round_n_rule_paths=list(round_n_rule_paths) if round_n_rule_paths else None,
            base_dir=resolved_base,
            offline=offline,
            skip_prefilter=skip_prefilter,
            transport=transport,
            command_builder=command_builder,
            skip_binary_check=skip_binary_check,
            yasa_version_override=yasa_version_override,
            git_bin=git_bin,
        )
    except (DatasetConfigError, HoldoutLeakageError, ValueError) as exc:
        return 2, [scrub_terminal_text(f"CONFIG_ERROR: {exc}", exp_settings.audit)], None
    except Exception as exc:  # noqa: BLE001
        return 1, [scrub_terminal_text(f"INTERNAL_ERROR: {exc}", exp_settings.audit)], None

    summary_lines = [
        f"YASA-Agent Eval v{__version__} | run_id={report.run_id} | status={report.run_status}",
        f"Dataset={report.dataset_name} | Baselines={len(report.baselines)} | "
        f"Tokens={report.total_tokens} ({report.usage_status}) | "
        f"Calls={report.total_llm_calls} | CacheHits={report.cache_hits}",
    ]
    for b in report.baselines:
        summary_lines.append(
            f"  [{b.baseline}] overall F1={b.overall.f1:.3f} "
            f"(R={b.overall.recall:.3f}, P={b.overall.precision:.3f}, "
            f"FP_Elim={b.overall.post_patch_fp_elimination_rate:.3f}, "
            f"err={b.overall.eval_error_count}, skip={b.overall.budget_skipped_count})"
        )

    try:
        rendered = write_eval_reports(report, output_dir, extra_secrets=secrets)
    except ReportWriteError as exc:
        err_lines = [
            *summary_lines,
            f"WRITE_ERROR (original_status={report.run_status}): {exc}",
        ]
        return 5, [scrub_terminal_text(line, exp_settings.audit) for line in err_lines], report

    summary_lines.append(
        f"Reports: json={rendered.json_path} md={rendered.markdown_path} html={rendered.html_path}"
    )
    code = exit_code_for_status(report.run_status)
    return code, [scrub_terminal_text(line, exp_settings.audit) for line in summary_lines], report


def execute_evolve(
    dataset_path: Path,
    *,
    output_dir: Path,
    config_path: Path | None = None,
    max_rounds: int = 3,
    dry_run: bool = False,
    base_dir: Path | None = None,
    offline: bool = False,
    skip_prefilter: bool = False,
    cli_overrides: dict[str, object] | None = None,
    transport: httpx.BaseTransport | None = None,
    command_builder: CommandBuilder | None = None,
    skip_binary_check: bool = False,
    yasa_version_override: str | None = None,
    git_bin: str | None = None,
    patch_proposer: PatchProposerFn | None = None,
) -> tuple[int, list[str], EvolutionRunReport | None]:
    """Run controlled RSI evolution loop and export evolution_report + leads + round ledgers."""
    try:
        exp_settings = load_experiment_config(config_path, cli=cli_overrides)
    except (ValueError, ValidationError, OSError) as exc:
        return 2, [f"CONFIG_ERROR: {redact_log_text(str(exc))}"], None

    resolved_base = base_dir or default_asset_base_dir()
    secrets = collect_secrets(exp_settings.audit)

    try:
        benchmark = load_benchmark_manifest(dataset_path)
        _check_experiment_output_boundary(
            output_dir, base_dir=resolved_base, manifest_dir=benchmark.manifest_dir
        )
    except (DatasetConfigError, ValueError) as exc:
        return 2, [scrub_terminal_text(f"CONFIG_ERROR: {exc}", exp_settings.audit)], None

    try:
        report = run_controlled_evolution(
            benchmark,
            exp_settings,
            repo_root=resolved_base,
            max_rounds=max_rounds,
            dry_run=dry_run,
            offline=offline,
            skip_prefilter=skip_prefilter,
            transport=transport,
            command_builder=command_builder,
            skip_binary_check=skip_binary_check,
            yasa_version_override=yasa_version_override,
            git_bin=git_bin,
            patch_proposer=patch_proposer,
        )
    except (DatasetConfigError, HoldoutLeakageError, ValueError) as exc:
        return 2, [scrub_terminal_text(f"CONFIG_ERROR: {exc}", exp_settings.audit)], None
    except Exception as exc:  # noqa: BLE001
        return 1, [scrub_terminal_text(f"INTERNAL_ERROR: {exc}", exp_settings.audit)], None

    accepted_n = sum(1 for r in report.rounds if r.decision == "ACCEPTED" and r.committed)
    summary_lines = [
        f"YASA-Agent Evolve v{__version__} | run_id={report.run_id} | "
        f"status={report.run_status} | stop={report.stop_reason} | dry_run={report.dry_run}",
        f"Rounds={len(report.rounds)} | Committed={accepted_n} | "
        f"UpstreamLeads={len(report.upstream_leads)} | "
        f"Tokens={report.total_tokens} ({report.usage_status}) | Calls={report.total_llm_calls}",
    ]

    try:
        rendered = write_evolution_reports(report, output_dir, extra_secrets=secrets)
    except ReportWriteError as exc:
        err_lines = [
            *summary_lines,
            f"WRITE_ERROR (original_status={report.run_status}): {exc}",
        ]
        return 5, [scrub_terminal_text(line, exp_settings.audit) for line in err_lines], report

    summary_lines.append(
        f"Reports: json={rendered.json_path} md={rendered.markdown_path} "
        f"html={rendered.html_path} leads={rendered.leads_path}"
    )
    code = exit_code_for_status(report.run_status)
    return code, [scrub_terminal_text(line, exp_settings.audit) for line in summary_lines], report


@app.command(name="eval")
def eval_cmd(
    dataset: Annotated[Path, typer.Option("--dataset", "-d", help="CVE-Pair 基准清单路径")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="实验报告根目录（按 run_id 建子目录）")
    ] = Path("eval_runs"),
    config: Annotated[Path | None, typer.Option("--config", "-c", help="YAML 配置文件路径")] = None,
    baseline: Annotated[
        list[str] | None,
        typer.Option("--baseline", "-b", help="基线名称（可重复，支持 6 路消融）"),
    ] = None,
    round_n_rule: Annotated[
        list[Path] | None,
        typer.Option(
            "--round-n-rule", help="yasa_agent_round_n 使用的进化后规则文件路径（可重复）"
        ),
    ] = None,
    max_tools_per_turn: Annotated[
        int | None,
        typer.Option("--max-tools-per-turn", help="单轮只读工具并行上限（1..16，默认 8）"),
    ] = None,
    locator_max_steps: Annotated[
        int | None,
        typer.Option("--locator-max-steps", help="分层定位子循环最大步数（1..6，默认 4）"),
    ] = None,
    eval_max_llm_calls: Annotated[
        int | None, typer.Option("--eval-max-llm-calls", help="整次评测最大 LLM 调用次数")
    ] = None,
    eval_max_total_tokens: Annotated[
        int | None, typer.Option("--eval-max-total-tokens", help="整次评测最大 Token 预算")
    ] = None,
    cache_path: Annotated[Path | None, typer.Option("--cache-path", help="SQLite 缓存路径")] = None,
    skip_prefilter: Annotated[
        bool, typer.Option("--skip-prefilter", help="跳过 fast 初筛阶段")
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="离线评测模式（跳过外部 LLM 请求）")
    ] = False,
) -> None:
    """对 CVE-Pair 基准执行多基线离线评测并导出 JSON / Markdown / 内联 SVG HTML 报告。"""
    cli_overrides: dict[str, object] = {}
    if max_tools_per_turn is not None:
        cli_overrides["max_readonly_calls_per_turn"] = max_tools_per_turn
    if locator_max_steps is not None:
        cli_overrides["locator_max_steps"] = locator_max_steps
    if eval_max_llm_calls is not None:
        cli_overrides["eval_max_llm_calls"] = eval_max_llm_calls
    if eval_max_total_tokens is not None:
        cli_overrides["eval_max_total_tokens"] = eval_max_total_tokens
    if cache_path is not None:
        cli_overrides["cache_path"] = cache_path

    valid_baselines = {
        "pure_yasa_default",
        "single_pass_llm",
        "yasa_single_shot",
        "yasa_agent_round_0",
        "yasa_agent_locator",
        "yasa_agent_round_n",
    }
    selected: list[BaselineKind] = ["pure_yasa_default", "yasa_agent_round_0"]
    if baseline:
        if len(set(baseline)) != len(baseline):
            typer.echo("CONFIG_ERROR: Duplicate baseline names are not allowed", err=True)
            raise typer.Exit(code=2)
        for name in baseline:
            if name not in valid_baselines:
                typer.echo(f"CONFIG_ERROR: Unknown baseline '{name}'", err=True)
                raise typer.Exit(code=2)
        selected = [b for b in baseline]  # type: ignore[misc]

    code, lines, _ = execute_eval(
        dataset,
        output_dir=output,
        config_path=config,
        baselines=selected,
        round_n_rule_paths=round_n_rule,
        offline=offline,
        skip_prefilter=skip_prefilter,
        cli_overrides=cli_overrides,
    )
    for line in lines:
        is_err = code != 0 and (
            line.startswith("CONFIG_ERROR")
            or line.startswith("WRITE_ERROR")
            or line.startswith("INTERNAL_ERROR")
        )
        typer.echo(line, err=is_err)
    raise typer.Exit(code=code)


@app.command()
def evolve(
    dataset: Annotated[Path, typer.Option("--dataset", "-d", help="CVE-Pair 基准清单路径")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="实验报告根目录（按 run_id 建子目录）")
    ] = Path("eval_runs"),
    config: Annotated[Path | None, typer.Option("--config", "-c", help="YAML 配置文件路径")] = None,
    max_rounds: Annotated[int, typer.Option("--max-rounds", help="最大受控进化轮次")] = 3,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="演练模式（原 artifacts/ 全程零写入）")
    ] = False,
    evolve_max_llm_calls: Annotated[
        int | None, typer.Option("--evolve-max-llm-calls", help="整次进化最大 LLM 调用次数")
    ] = None,
    evolve_max_total_tokens: Annotated[
        int | None, typer.Option("--evolve-max-total-tokens", help="整次进化最大 Token 预算")
    ] = None,
    proposer_mode: Annotated[
        str | None,
        typer.Option("--proposer-mode", help="进化补丁提议模式：agent（默认）或 deterministic"),
    ] = None,
    evolve_agent_max_steps: Annotated[
        int | None,
        typer.Option("--evolve-agent-max-steps", help="进化侧有界 Agent 最大决策步数（1..20）"),
    ] = None,
    cache_path: Annotated[Path | None, typer.Option("--cache-path", help="SQLite 缓存路径")] = None,
    skip_prefilter: Annotated[
        bool, typer.Option("--skip-prefilter", help="跳过 fast 初筛阶段")
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="离线模式（跳过外部 LLM 请求）")
    ] = False,
) -> None:
    """运行 Train 归因 + Holdout 零退化门禁的受控可变资产进化闭环。"""
    cli_overrides: dict[str, object] = {}
    if evolve_max_llm_calls is not None:
        cli_overrides["evolve_max_llm_calls"] = evolve_max_llm_calls
    if evolve_max_total_tokens is not None:
        cli_overrides["evolve_max_total_tokens"] = evolve_max_total_tokens
    if proposer_mode is not None:
        cli_overrides["proposer_mode"] = proposer_mode
    if evolve_agent_max_steps is not None:
        cli_overrides["evolve_agent_max_steps"] = evolve_agent_max_steps
    if cache_path is not None:
        cli_overrides["cache_path"] = cache_path

    code, lines, _ = execute_evolve(
        dataset,
        output_dir=output,
        config_path=config,
        max_rounds=max_rounds,
        dry_run=dry_run,
        offline=offline,
        skip_prefilter=skip_prefilter,
        cli_overrides=cli_overrides,
    )
    for line in lines:
        is_err = code != 0 and (
            line.startswith("CONFIG_ERROR")
            or line.startswith("WRITE_ERROR")
            or line.startswith("INTERNAL_ERROR")
        )
        typer.echo(line, err=is_err)
    raise typer.Exit(code=code)


def execute_package_disclosure(
    report_path: Path,
    *,
    output_dir: Path,
    eval_report_path: Path | None = None,
    upstream_leads_dir: Path | None = None,
    target_root: Path | None = None,
    extra_secrets: Sequence[str] = (),
) -> tuple[int, list[str], DisclosurePackageResult | None]:
    """Offline defensive disclosure & upstream leads packager (zero network, no auto-submit)."""
    try:
        res = package_disclosure_bundle(
            report_path,
            output_dir,
            eval_report_path=eval_report_path,
            upstream_leads_dir=upstream_leads_dir,
            target_root=target_root,
            extra_secrets=extra_secrets,
        )
    except DisclosureConfigError as exc:
        return 2, [f"CONFIG_ERROR: {redact_log_text(str(exc))}"], None
    except (ReportWriteError, RedactionError) as exc:
        return 5, [f"WRITE_ERROR: {redact_log_text(str(exc))}"], None
    except Exception as exc:  # noqa: BLE001
        return 1, [f"INTERNAL_ERROR: {redact_log_text(str(exc))}"], None

    lines = [
        f"YASA-Agent v{__version__} | package-disclosure | output={res.output_dir}",
        f"Eligible={res.eligible_count} | Excluded={res.excluded_count} | "
        f"TargetRootChecked={res.target_root_checked} | Files={len(res.file_sha256)}",
        f"Index={res.index_path} | Manifest={res.manifest_path}",
    ]
    return 0, lines, res


@app.command(name="package-disclosure")
def package_disclosure(
    report: Annotated[Path, typer.Option("--report", "-r", help="冻结版 audit_report.json 路径")],
    output: Annotated[
        Path, typer.Option("--output", "-o", help="尚不存在的独立防御性披露包输出目录")
    ],
    eval_report: Annotated[
        Path | None,
        typer.Option("--eval-report", help="可选冻结版 eval_report.json 路径（生成消融摘要）"),
    ] = None,
    upstream_leads: Annotated[
        Path | None,
        typer.Option("--upstream-leads", help="可选 YASA 上游缺陷复现 Markdown 目录"),
    ] = None,
    target_root: Annotated[
        Path | None,
        typer.Option("--target-root", help="可选目标仓库根目录（用于强制核验输出位于目标仓外）"),
    ] = None,
) -> None:
    """离线打包严格合格的防御性披露草稿、消融摘要与脱敏上游线索供人工审阅（零网络、零自动提交）。"""
    code, lines, _ = execute_package_disclosure(
        report,
        output_dir=output,
        eval_report_path=eval_report,
        upstream_leads_dir=upstream_leads,
        target_root=target_root,
    )
    for line in lines:
        is_err = code != 0 and (
            line.startswith("CONFIG_ERROR")
            or line.startswith("WRITE_ERROR")
            or line.startswith("INTERNAL_ERROR")
        )
        typer.echo(line, err=is_err)
    raise typer.Exit(code=code)
