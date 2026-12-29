"""Redacted, offline views and per-file publication of experiment reports."""

import errno
import html
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from typing import Any, Literal, get_origin

import jinja2
from pydantic import BaseModel

from ..report import ReportWriteError
from ..runtime_diagnostics import FILENAME, RuntimeDiagnostics, serialize_diagnostics
from ..security import HEADER_FIELD_PATTERN, REDACTED_TOKEN, Redactor
from .models import (
    AnyEvalReport,
    AnyEvolutionReport,
    BaselineResult,
    BaselineResultV1,
    EvalReportV12,
    EvolutionRunReportV11,
    RoundRecord,
    SplitMetrics,
    UpstreamEngineLead,
)
from .svg_charts import build_baseline_bar_chart, build_evolution_line_chart

_ENV = jinja2.Environment(
    loader=jinja2.PackageLoader(__package__, "templates"),
    autoescape=jinja2.select_autoescape(["html", "xml"], default=True),
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_REDACTED = REDACTED_TOKEN
_HEADER = HEADER_FIELD_PATTERN


@dataclass(frozen=True)
class EvalReportPaths:
    run_dir: Path
    json_path: Path
    markdown_path: Path
    html_path: Path


@dataclass(frozen=True)
class EvolutionReportPaths(EvalReportPaths):
    leads_path: Path
    round_dirs: list[Path]


class _RoundLedger(RoundRecord):
    """The standalone ledger also captures the comparison point before the gate."""

    baseline_train_metrics: SplitMetrics
    baseline_holdout_metrics: SplitMetrics


def sanitize_experiment_value(value: Any, *, extra_secrets: Sequence[str] = ()) -> Any:
    """Copy experiment data, preserving model field names and disambiguating redacted keys."""
    unified = Redactor((), extra_secrets=extra_secrets)

    def redact(text: str) -> str:
        return unified.text(text)

    def clean(item: Any, *, tier_counts: bool = False) -> Any:
        if isinstance(item, BaseModel):
            return {
                name: getattr(item, name)
                if get_origin(field.annotation) is Literal
                else clean(getattr(item, name), tier_counts=name == "tokens_by_tier")
                for name, field in type(item).model_fields.items()
            }
        if isinstance(item, str | BaseException):
            return redact(str(item))
        if isinstance(item, Mapping):
            result = {}
            for key, child in item.items():
                header = isinstance(key, str) and _HEADER.fullmatch(key.strip())
                label = _REDACTED if header else clean(key)
                unique = label
                suffix = 2
                while unique in result:
                    unique = f"{label} ({suffix})"
                    suffix += 1
                # A tier name can resemble a credential header. Its count is still numeric.
                if header and not tier_counts:
                    result[unique] = _REDACTED
                else:
                    result[unique] = clean(child)
            return result
        if isinstance(item, list | tuple):
            return [clean(child) for child in item]
        return item

    return clean(value)


def sanitize_eval_report[T: AnyEvalReport](report: T, *, extra_secrets: Sequence[str] = ()) -> T:
    return type(report).model_validate(
        sanitize_experiment_value(report, extra_secrets=extra_secrets)
    )


def sanitize_evolution_report[T: AnyEvolutionReport](
    report: T, *, extra_secrets: Sequence[str] = ()
) -> T:
    return type(report).model_validate(
        sanitize_experiment_value(report, extra_secrets=extra_secrets)
    )


def _inline(value: object) -> str:
    text = "未知" if value is None else " ".join(str(value).splitlines())
    return re.sub(r"([\\`*\[\]|~])", r"\\\1", html.escape(text, quote=False))


def _block(text: str) -> str:
    longest = max(map(len, re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{html.escape(text, quote=False)}\n{fence}"


def _summary(report: AnyEvalReport | AnyEvolutionReport, *, show_elapsed: bool) -> list[str]:
    elapsed_part = (
        f" · 耗时 {report.elapsed_ms} ms"
        if show_elapsed and isinstance(report, (EvalReportV12, EvolutionRunReportV11))
        else ""
    )
    lines = [
        f"- 运行 {_inline(report.run_id)} · {report.run_status} · "
        f"{report.created_at.isoformat()}{elapsed_part}",
        f"- 数据集 {_inline(report.dataset_name)} · 版本 {report.schema_version}",
        f"- Token {report.total_tokens}（{report.usage_status}）"
        f"· LLM 调用 {report.total_llm_calls}",
        f"- 缓存命中 {report.cache_hits} · 未命中 {report.cache_misses}",
        "",
    ]
    for warning in report.warnings:
        lines.extend(["**警示**", "", _block(warning), ""])
    return lines


def _metrics(label: str, metrics: SplitMetrics | None) -> str:
    if metrics is None:
        return f"- {label} · 缺失"
    return (
        f"- {label} · Recall {metrics.recall:.2%} · Precision {metrics.precision:.2%} · "
        f"Post-Patch FP 消除率 {metrics.post_patch_fp_elimination_rate:.2%} · F1 {metrics.f1:.2%}"
        f" · 错误 {metrics.eval_error_count} · 预算跳过 {metrics.budget_skipped_count}"
    )


def _baseline(baseline: BaselineResult | BaselineResultV1 | None) -> list[str]:
    if baseline is None:
        return ["基线不可用", ""]
    return [
        f"{baseline.baseline} · Token {baseline.total_tokens} · LLM 调用 {baseline.llm_calls_used}",
        "",
        _metrics("总体", baseline.overall),
        _metrics("Train", baseline.train),
        _metrics("Holdout", baseline.holdout),
        "",
    ]


def _eval_markdown(report: AnyEvalReport, *, show_elapsed: bool = True) -> str:
    lines = ["# YASA 基线评测", "", *_summary(report, show_elapsed=show_elapsed)]
    if not report.baselines:
        lines.extend(["基线不可用", ""])
    for index, baseline in enumerate(report.baselines, 1):
        lines.extend([f"## 基线 {index}", "", *_baseline(baseline)])
        for case in baseline.case_outcomes:
            lines.append(
                f"- {_inline(case.case_id)} · {case.split} · {_inline(case.cwe_tag)} · "
                f"{case.pre_patch_status} → {case.post_patch_status} · Token {case.tokens_used}"
            )
            for note in case.notes:
                lines.extend(["", _block(note), ""])
        lines.append("")
    return "\n".join(lines)


def _leads_markdown(leads: Sequence[UpstreamEngineLead]) -> str:
    lines = ["## YASA 引擎线索", ""]
    if not leads:
        lines.extend(["暂无上游引擎线索。", ""])
    for lead in leads:
        lines.extend(
            [
                f"### {_inline(lead.lead_id)} · {_inline(lead.gap_type)}",
                "",
                f"{_inline(lead.case_id)} · {_inline(lead.cwe_tag)}"
                f" · YASA {_inline(lead.yasa_version)}",
                "",
                _inline(lead.summary),
                "",
                _block(lead.repro_notes),
                "",
            ]
        )
    return "\n".join(lines)


def _evolution_markdown(report: AnyEvolutionReport, *, show_elapsed: bool = True) -> str:
    lines = [
        "# YASA 受控进化",
        "",
        *_summary(report, show_elapsed=show_elapsed),
        f"停止原因 {report.stop_reason} · dry_run={report.dry_run}",
        "",
        "## Round 0 · 初始基线",
        "",
        *_baseline(report.initial_baseline),
        "## 最终生效基线",
        "",
        *_baseline(report.final_baseline),
    ]
    for record in report.rounds:
        lines.extend(
            [
                f"## Round {record.round_index} · {record.decision or '门禁中断'}",
                "",
                f"committed={_inline(record.committed)} · Token {record.tokens_used}"
                f" · LLM 调用 {record.llm_calls_used}",
                "",
                _block(record.decision_reason),
                "",
                _metrics("Train", record.train_metrics),
                _metrics("Holdout", record.holdout_metrics),
                "",
            ]
        )
        for attr in record.attributions:
            lines.append(
                f"- {_inline(attr.case_id)} · {attr.failure_type} · {attr.category} · "
                f"{attr.confidence:.2%} · {_inline(attr.summary)}"
            )
        lines.append("")
        if patch := record.candidate_patch:
            lines.extend(
                [
                    f"候选补丁 {_inline(patch.target_rel_path)} · {_inline(patch.rationale)}",
                    "",
                    _block(patch.unified_diff),
                    "",
                ]
            )
    lines.append(_leads_markdown(report.upstream_leads))
    return "\n".join(lines)


def _eval_html(report: AnyEvalReport, *, show_elapsed: bool = True) -> str:
    return _ENV.get_template("eval_report.html").render(
        report=report, show_elapsed=show_elapsed, chart=build_baseline_bar_chart(report.baselines)
    )


def _evolution_html(report: AnyEvolutionReport, *, show_elapsed: bool = True) -> str:
    return _ENV.get_template("evolution_report.html").render(
        report=report,
        show_elapsed=show_elapsed,
        chart=build_evolution_line_chart(report.initial_baseline, report.rounds),
    )


def render_eval_markdown(report: AnyEvalReport, *, extra_secrets: Sequence[str] = ()) -> str:
    return _eval_markdown(sanitize_eval_report(report, extra_secrets=extra_secrets))


def render_eval_html(report: AnyEvalReport, *, extra_secrets: Sequence[str] = ()) -> str:
    return _eval_html(sanitize_eval_report(report, extra_secrets=extra_secrets))


def render_evolution_markdown(
    report: AnyEvolutionReport, *, extra_secrets: Sequence[str] = ()
) -> str:
    return _evolution_markdown(sanitize_evolution_report(report, extra_secrets=extra_secrets))


def render_evolution_html(report: AnyEvolutionReport, *, extra_secrets: Sequence[str] = ()) -> str:
    return _evolution_html(sanitize_evolution_report(report, extra_secrets=extra_secrets))


def render_upstream_leads_markdown(
    leads: Sequence[UpstreamEngineLead], *, extra_secrets: Sequence[str] = ()
) -> str:
    cleaned = sanitize_experiment_value(list(leads), extra_secrets=extra_secrets)
    return _leads_markdown([UpstreamEngineLead.model_validate(lead) for lead in cleaned])


def _run_directory(root: Path, run_id: str) -> Path:
    if (
        not run_id.strip()
        or run_id in {".", ".."}
        or "/" in run_id
        or "\\" in run_id
        or "\x00" in run_id
        or PureWindowsPath(run_id).drive
    ):
        raise ValueError("Invalid experiment run ID")
    return root / run_id


def _check_target(path: Path) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.absolute().parents):
        raise OSError(errno.ELOOP, "Symbolic link in report path")
    if path.exists() and not path.is_file():
        raise OSError(errno.EISDIR if path.is_dir() else errno.EINVAL, "Invalid report target")


def _check_dir_target(path: Path) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.absolute().parents):
        raise OSError(errno.ELOOP, "Symbolic link in report directory")
    if path.exists() and not path.is_dir():
        raise OSError(errno.ENOTDIR, "Report root is not a directory")


def _publish(
    documents: dict[Path, str | Callable[[], str]],
    json_path: Path,
    json_builder: Callable[[], str],
    run_dir: Path,
    status: str,
) -> None:
    """Create fresh run_dir, publish display/attachment files first, then publish JSON last."""
    visible = []
    target = "报告目录"
    try:
        output_root = run_dir.parent
        _check_dir_target(output_root)
        if run_dir.is_symlink() or run_dir.exists():
            raise OSError(errno.EEXIST, "Run directory already exists")
        for path in (*documents, json_path):
            target = str(path.relative_to(run_dir))
            _check_target(path)

        output_root.mkdir(parents=True, exist_ok=True)
        run_dir.mkdir(exist_ok=False)

        for path, content in documents.items():
            target = str(path.relative_to(run_dir))
            _check_target(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", newline="", dir=path.parent, delete_on_close=False
            ) as staged:
                staged.write(content() if callable(content) else content)
                staged.close()
                _check_target(path)
                os.replace(staged.name, path)
                visible.append(target)

        target = str(json_path.relative_to(run_dir))
        _check_target(json_path)
        json_content = json_builder()
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=json_path.parent, delete_on_close=False
        ) as staged:
            staged.write(json_content)
            staged.close()
            _check_target(json_path)
            os.replace(staged.name, json_path)
            visible.append(target)
    except (OSError, ValueError) as exc:
        reason = (
            os.strerror(exc.errno) if isinstance(exc, OSError) and exc.errno else type(exc).__name__
        )
        details = "、".join(visible) or "无"
        raise ReportWriteError(
            f"无法写入 {target}（{status}）：{reason}。已可见文件：{details}"
        ) from None


def write_eval_reports(
    report: AnyEvalReport,
    output_root: Path,
    *,
    extra_secrets: Sequence[str] = (),
    elapsed_ms_fn: Callable[[], int] | None = None,
    diagnostics_builder: Callable[[], RuntimeDiagnostics] | None = None,
) -> EvalReportPaths:
    try:
        cleaned = sanitize_eval_report(report, extra_secrets=extra_secrets)
        directory = _run_directory(output_root, cleaned.run_id)
        paths = EvalReportPaths(
            directory,
            directory / "eval_report.json",
            directory / "eval_report.md",
            directory / "eval_report.html",
        )
        documents = {
            paths.markdown_path: _eval_markdown(cleaned, show_elapsed=elapsed_ms_fn is None),
            paths.html_path: _eval_html(cleaned, show_elapsed=elapsed_ms_fn is None),
        }
    except Exception:
        raise ReportWriteError(f"无法准备评测报告（{report.run_status}）") from None

    def _build_json() -> str:
        final = cleaned
        if elapsed_ms_fn is not None and isinstance(final, EvalReportV12):
            final = final.model_copy(update={"elapsed_ms": elapsed_ms_fn()})
        return final.model_dump_json(indent=2)

    if diagnostics_builder is not None:
        documents[directory / FILENAME] = lambda: serialize_diagnostics(
            diagnostics_builder(), cleaned.run_id, "eval", extra_secrets
        )
    _publish(documents, paths.json_path, _build_json, directory, cleaned.run_status)
    return paths


def write_evolution_reports(
    report: AnyEvolutionReport,
    output_root: Path,
    *,
    extra_secrets: Sequence[str] = (),
    elapsed_ms_fn: Callable[[], int] | None = None,
) -> EvolutionReportPaths:
    try:
        cleaned = sanitize_evolution_report(report, extra_secrets=extra_secrets)
        directory = _run_directory(output_root, cleaned.run_id)
        paths = EvolutionReportPaths(
            directory,
            directory / "evolution_report.json",
            directory / "evolution_report.md",
            directory / "evolution_report.html",
            directory / "yasa_engine_leads.md",
            [directory / f"round_{r.round_index}" for r in cleaned.rounds],
        )
        if len(set(paths.round_dirs)) != len(paths.round_dirs):
            raise ValueError("Duplicate round index")
        documents = {
            paths.markdown_path: _evolution_markdown(cleaned, show_elapsed=elapsed_ms_fn is None),
            paths.html_path: _evolution_html(cleaned, show_elapsed=elapsed_ms_fn is None),
            paths.leads_path: _leads_markdown(cleaned.upstream_leads),
        }
        if cleaned.initial_baseline is not None:
            train, holdout = cleaned.initial_baseline.train, cleaned.initial_baseline.holdout
            for record, folder in zip(cleaned.rounds, paths.round_dirs, strict=True):
                ledger = _RoundLedger(
                    **record.model_dump(),
                    baseline_train_metrics=train,
                    baseline_holdout_metrics=holdout,
                )
                documents[folder / "round.json"] = ledger.model_dump_json(indent=2)
                if record.candidate_patch is not None:
                    documents[folder / "candidate.diff"] = record.candidate_patch.unified_diff
                if record.committed is True:
                    train, holdout = record.train_metrics, record.holdout_metrics
    except Exception:
        raise ReportWriteError(f"无法准备进化报告（{report.run_status}）") from None

    def _build_json() -> str:
        final = cleaned
        if elapsed_ms_fn is not None and isinstance(final, EvolutionRunReportV11):
            final = final.model_copy(update={"elapsed_ms": elapsed_ms_fn()})
        return final.model_dump_json(indent=2)

    _publish(documents, paths.json_path, _build_json, directory, cleaned.run_status)
    return paths
