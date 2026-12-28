"""Markdown renderer. Untrusted inline text cannot introduce extra blocks or links."""

import html
import re
from collections.abc import Mapping

from ..models import AuditVerdictV1
from ._view import HIGH, REVIEW_NOTE, WARNING_NOTE, ReportView, display


def _inline(value: object) -> str:
    text = " ".join(display(value).splitlines())
    return re.sub(r"([\\`*\[\]|~])", r"\\\1", html.escape(text, quote=False))


def _block(text: str) -> str:
    longest = max(map(len, re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{html.escape(text, quote=False)}\n{fence}"


def _rows(values: Mapping[str, object]) -> list[str]:
    return [f"- {_inline(k)}：{_inline(v)}" for k, v in values.items()] or ["暂无记录"]


def _entry(view: ReportView, verdict: AuditVerdictV1) -> list[str]:
    fid = verdict.finding_id
    finding = view.findings.get(fid)
    lines = [
        f"#### {_inline(fid)} · 置信度 {_inline(verdict.confidence)}",
        "",
        f"模型 {_inline(verdict.model_used)} · 引用验真 {verdict.verification_status}",
        "",
    ]
    if verdict.error_reason:
        lines.extend([f"错误原因 error_reason：{_inline(verdict.error_reason)}", ""])
    if verdict.falsification_summary:
        lines.extend([f"反证摘要：{_inline(verdict.falsification_summary)}", ""])
    if finding:
        lines.extend(
            [
                f"规则 {_inline(finding.rule_name)} · {_inline(finding.checker_id)} · "
                f"{_inline(finding.cwe_tag)}",
                "",
                f"入口 {_inline(finding.entrypoint_file)} · {_inline(finding.entrypoint_func)} "
                f"{_inline(finding.entrypoint_attr)} → 终点 "
                f"{_inline(finding.sink_file)}:{finding.sink_line}",
                "",
                "**轨迹跳点**",
                "",
            ]
        )
        for index, hop in enumerate(finding.hops, 1):
            lines.extend(
                [
                    f"{index}. {_inline(hop.role)} · {_inline(hop.file_path)}:"
                    f"{hop.start_line}-{hop.end_line}",
                    "",
                    _block(hop.snippet),
                    "",
                ]
            )
    if summary := view.slices.get(fid):
        lines.extend(
            [
                f"切片模式 {summary.fallback_mode} · 已截断 {display(summary.truncated)}",
                "",
            ]
        )
    if verdict.evidence or verdict.status == HIGH:
        lines.extend(["**源码引用**", ""])
        for item in verdict.evidence:
            lines.extend(
                [
                    f"{_inline(item.file_path)}:{item.start_line}-{item.end_line} · "
                    f"verified={str(item.verified).lower()} · {_inline(item.reason)}",
                    "",
                    _block(item.symbol_or_quote),
                    "",
                ]
            )
        if not verdict.evidence:
            lines.extend(["未提供引用", ""])
    if verdict.checklist or verdict.status == HIGH:
        lines.extend(["**2 分钟是非核对清单**", ""])
        for check in verdict.checklist:
            lines.append(
                f"- [ ] {_inline(check.question)}（{_inline(check.file_path)}:{check.line}，"
                f"存在问题时预期 {check.expected_if_vulnerable}）"
            )
        if not verdict.checklist:
            lines.append("未提供核对项，须人工复核。")
        lines.append("")
    if verdict.remediation_suggestion:
        lines.extend([f"**修改建议**：{_inline(verdict.remediation_suggestion)}", ""])
    if adv_rel := view.advisory_links.get(fid):
        lines.extend([f"**社区披露草稿**：`{_inline(adv_rel)}`", ""])
    trace = getattr(verdict, "investigation_trace", None) or []
    if trace:
        lines.extend(["**有界只读取证轨迹（仅元数据）**", ""])
        for step in trace:
            loc = f" · {_inline(step.target_path)}" if step.target_path else ""
            rng = f":{step.line_range[0]}-{step.line_range[1]}" if step.line_range else ""
            sym = f" · symbol={_inline(step.symbol)}" if step.symbol else ""
            lines.append(
                f"- Step {step.step_index} `{step.tool_name}` ({step.status_code}, "
                f"items={step.item_count}, {step.elapsed_ms}ms){loc}{rng}{sym}"
            )
        lines.append("")
    return lines


def markdown(view: ReportView) -> str:
    lines = ["# YASA 审计报告", "", "## 执行摘要", ""]
    if view.alerts:
        lines.extend([f"> **⚠ 覆盖与异常警示** {WARNING_NOTE}", ">"])
        lines.extend(f"> - {_inline(alert)}" for alert in view.alerts)
        lines.append("")
    lines.extend([*_rows(view.summary), "", "## 高置信条目", "", REVIEW_NOTE, ""])
    lines.extend([f"### {HIGH}（{len(view.groups[HIGH])}）", ""])
    for verdict in view.groups[HIGH]:
        lines.extend(_entry(view, verdict))
    lines.extend(["## 其他条目明细", ""])
    for status, items in view.groups.items():
        if status == HIGH or not items:
            continue
        lines.extend([f"### {status}（{len(items)}）", ""])
        for verdict in items:
            lines.extend(_entry(view, verdict))
    lines.extend(["## 扫描覆盖与遥测账单", "", *_rows(view.coverage), ""])
    if view.log:
        lines.extend(["### 诊断日志摘要", "", _block(view.log), ""])
    lines.extend(
        [
            "### 阶段耗时 stage_timings_ms（毫秒）",
            "",
            *_rows(view.timings),
            "",
            "### 分层 Token 消耗 tokens_by_tier",
            "",
            *_rows(view.tokens),
            "",
            *_rows(view.billing),
            "",
        ]
    )
    return "\n".join(lines)
