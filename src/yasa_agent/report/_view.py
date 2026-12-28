"""Shared ordering, labels and diagnostic information for both human-readable formats."""

from collections.abc import Mapping

from ..models import AnyAuditReport, AuditReport, AuditReportV13, AuditVerdictV1

HIGH = "HIGH_CONFIDENCE"
REVIEW = "NEEDS_REVIEW_UNVERIFIED"
SECONDARY = ("FALSE_POSITIVE", "BUDGET_SKIPPED", "LLM_ERROR")
REVIEW_NOTE = "引用验真仅表示可定位，结论须由人工按核对清单复核。"
WARNING_NOTE = "结果可能不完整，不能据此断定目标安全。"


def display(value: object) -> str:
    if value is None:
        return "未知"
    if isinstance(value, bool):
        return "是" if value else "否"
    return str(value)


def _alerts(report: AnyAuditReport) -> list[str]:
    scan = report.scan_diagnostics
    alerts = []
    if report.run_status != "COMPLETED" or scan.run_status != "COMPLETED":
        alerts.append(f"运行状态 {report.run_status}，扫描状态 {scan.run_status}")
    if scan.run_status in {"ENGINE_ERROR", "INVALID_OUTPUT", "CONFIG_ERROR"}:
        if scan.yasa_exit_code is not None:
            alerts.append(f"引擎退出码 {scan.yasa_exit_code}")
        if not scan.warnings and scan.log_excerpt.strip():
            reason = scan.log_excerpt.strip()
            if len(reason) > 240:
                reason = "…" + reason[-240:]
            alerts.append(f"诊断日志末尾 {reason}")
    if scan.timed_out or "TIMED_OUT" in (report.run_status, scan.run_status):
        alerts.append(f"扫描超时（timed_out），限制 {scan.timeout_seconds} 秒")
    if report.telemetry.budget_tripped:
        alerts.append("预算熔断（budget_tripped），部分研判可能未完成")
    for path, reason in scan.parse_failures.items():
        alerts.append(f"解析失败（parse_failures） {path} — {reason or '原因未知'}")
    for path, reason in scan.skipped_symlinks.items():
        alerts.append(f"已跳过符号链接（skipped_symlinks） {path} — {reason or '原因未知'}")
    alerts.extend(scan.warnings)
    for verdict in report.verdicts:
        if verdict.status in {"LLM_ERROR", "BUDGET_SKIPPED"}:
            alerts.append(f"{verdict.status} · {verdict.finding_id} — {verdict.error_reason}")
    if alerts and not (scan.parse_failures or scan.skipped_symlinks):
        alerts.append("受影响的文件范围未知")
    return alerts


class ReportView:
    def __init__(
        self,
        report: AnyAuditReport,
        *,
        advisory_links: Mapping[str, str] | None = None,
        show_elapsed: bool = True,
    ):
        scan = report.scan_diagnostics
        usage = report.telemetry
        self.log = scan.log_excerpt
        self.alerts = _alerts(report)
        self.advisory_links: dict[str, str] = dict(advisory_links or {})
        self.findings = {finding.finding_id: finding for finding in report.findings}
        self.slices = {item.finding_id: item for item in report.slices_summary}
        self.groups: dict[str, list[AuditVerdictV1]] = {
            status: [] for status in (HIGH, REVIEW, *SECONDARY)
        }
        for verdict in report.verdicts:
            self.groups[verdict.status].append(verdict)
        self.groups[HIGH].sort(key=lambda item: item.confidence or 0.0, reverse=True)
        audit_mode_entry = (
            {"审计模式 audit_mode": report.audit_mode}
            if isinstance(report, (AuditReport, AuditReportV13))
            else {}
        )
        elapsed_entry = (
            {"运行耗时 elapsed_ms": f"{report.elapsed_ms} ms"}
            if show_elapsed and isinstance(report, AuditReportV13)
            else {}
        )
        self.summary = {
            "运行状态 run_status": report.run_status,
            **audit_mode_entry,
            **elapsed_entry,
            "目标 target_repo_name": report.target_repo_name,
            "run_id": report.run_id,
            "created_at": report.created_at.isoformat(),
            "schema_version": report.schema_version,
            "app_version": report.app_version,
            "yasa_version": report.yasa_version,
            "仓库 repo_fingerprint": report.repo_fingerprint,
            "配置 config_fingerprint": report.config_fingerprint,
            "规则 rule_bundle_hash": (
                report.rule_manifest.rule_bundle_hash if report.rule_manifest else None
            ),
            **{f"模板 playbook_hashes · {k}": v for k, v in report.playbook_hashes.items()},
            **{status: len(items) for status, items in self.groups.items()},
        }
        self.coverage = {
            "扫描状态": scan.run_status,
            "yasa_exit_code": scan.yasa_exit_code,
            "files_scanned": scan.files_scanned,
            "entrypoints_count": scan.entrypoints_count,
            "sources_count": scan.sources_count,
            "sinks_count": scan.sinks_count,
            "排除目录 excluded_dirs": "、".join(scan.excluded_dirs) or "无",
            "解析失败 parse_failures": len(scan.parse_failures),
            "跳过链接 skipped_symlinks": len(scan.skipped_symlinks),
            "超时 timed_out": scan.timed_out,
            "预算熔断 budget_tripped": usage.budget_tripped,
            "切片截断数": sum(item.truncated for item in report.slices_summary),
        }
        self.billing = {
            "模型调用 llm_calls_used / llm_calls_limit": (
                f"{usage.llm_calls_used} / {usage.llm_calls_limit}"
            ),
            "用量来源 usage_status": usage.usage_status,
            "缓存命中 cache_hits": usage.cache_hits,
            "缓存未命中 cache_misses": usage.cache_misses,
            "引用拒绝 hallucination_rejected_count": usage.hallucination_rejected_count,
        }
        self.timings = usage.stage_timings_ms
        self.tokens = usage.tokens_by_tier
