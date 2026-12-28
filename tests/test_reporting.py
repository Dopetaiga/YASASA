import json
import re
from pathlib import Path

import pytest

from yasa_agent.models import (
    AuditReport,
    AuditReportV1,
    AuditReportV11,
    AuditVerdict,
    RunStatus,
    VerdictStatus,
    parse_audit_report_json,
)
from yasa_agent.report import (
    RenderedReportPaths,
    ReportWriteError,
    render_html,
    render_markdown,
    sanitize_report,
    write_reports,
)


def _secondary(status: VerdictStatus, reason: str | None = None) -> AuditVerdict:
    return AuditVerdict(
        finding_id=f"item-{status}",
        status=status,
        error_reason=reason,
        verification_status="NOT_APPLICABLE",
        evidence=[],
        checklist=[],
    )


@pytest.fixture
def report() -> AuditReport:
    return AuditReport.model_validate(
        {
            "run_id": "run-123",
            "created_at": "2026-01-01T00:00:00Z",
            "app_version": "0.1.0",
            "yasa_version": "fixture-v2",
            "target_repo_name": "示例项目",
            "repo_fingerprint": "repo-123",
            "config_fingerprint": "config-123",
            "rule_manifest": {"rule_files": ["rules.json"], "rule_bundle_hash": "rules-123"},
            "playbook_hashes": {"critic": "template-123"},
            "run_status": "COMPLETED",
            "scan_diagnostics": {
                "run_status": "COMPLETED",
                "yasa_exit_code": 0,
                "yasa_version": "fixture-v2",
                "excluded_dirs": ["docs"],
                "skipped_symlinks": {},
                "parse_failures": {},
                "files_scanned": 11,
                "entrypoints_count": 5,
                "sources_count": 3,
                "sinks_count": 2,
                "mem_limit_env_mb": 512,
                "timeout_seconds": 120,
                "timed_out": False,
                "log_excerpt": "扫描结束",
                "warnings": [],
            },
            "findings": [
                {
                    "finding_id": "first",
                    "checker_id": "sample-check",
                    "rule_name": "示例规则",
                    "cwe_tag": "sample-tag",
                    "entrypoint_file": "main.py",
                    "entrypoint_func": "main",
                    "entrypoint_attr": "item",
                    "sink_file": "view.py",
                    "sink_line": 7,
                    "hops": [
                        {
                            "file_path": "main.py",
                            "start_line": 2,
                            "end_line": 3,
                            "role": "入口",
                            "snippet": "read_item()",
                        },
                        {
                            "file_path": "view.py",
                            "start_line": 7,
                            "end_line": 7,
                            "role": "终点",
                            "snippet": "show(item)",
                        },
                    ],
                }
            ],
            "slices_summary": [
                {
                    "finding_id": "first",
                    "files_included": ["main.py", "view.py"],
                    "char_count": 30,
                    "estimated_tokens": 12,
                    "truncated": True,
                    "compression_ratio": 0.3,
                    "fallback_mode": "ast",
                    "notes": [],
                }
            ],
            "verdicts": [
                _secondary("FALSE_POSITIVE"),
                _secondary("NEEDS_REVIEW_UNVERIFIED"),
                {
                    "finding_id": "first",
                    "status": "HIGH_CONFIDENCE",
                    "confidence": 0.98,
                    "model_used": "demo",
                    "falsification_summary": "需要确认输入格式",
                    "remediation_suggestion": "统一输入格式",
                    "verification_status": "PASSED",
                    "evidence": [
                        {
                            "file_path": "view.py",
                            "start_line": 7,
                            "end_line": 7,
                            "symbol_or_quote": "item",
                            "reason": "匹配引用",
                            "verified": True,
                        }
                    ],
                    "checklist": [
                        {
                            "file_path": "view.py",
                            "line": 7,
                            "question": "格式是否一致？",
                            "expected_if_vulnerable": "NO",
                        }
                    ],
                },
            ],
            "telemetry": {
                "stage_timings_ms": {"scan": 642},
                "llm_calls_used": 4,
                "llm_calls_limit": 15,
                "tokens_by_tier": {"fast": 1234, "strong": 5678},
                "usage_status": "mixed",
                "cache_hits": 21,
                "cache_misses": 4,
                "hallucination_rejected_count": 1,
                "budget_tripped": False,
            },
        }
    )


@pytest.mark.parametrize(
    ("version", "model"), [("1.0", AuditReportV1), ("1.1", AuditReportV11), ("1.2", AuditReport)]
)
@pytest.mark.parametrize("suffix", ["", "-draft"])
def test_preserve_redacted_report_contract(
    report: AuditReport, version: str, model: type, suffix: str
) -> None:
    data = report.model_dump(exclude_unset=True)
    data["schema_version"] = version + suffix
    data["scan_diagnostics"]["warnings"] = ["sk-first"]
    if version != "1.0":
        data["verdicts"][0]["investigation_trace"] = [
            dict(
                step_index=1,
                tool_name="search_code" if version == "1.2" else "read_file_lines",
                ok=True,
                status_code="OK",
                elapsed_ms=0,
                line_range=[1, 2],
                symbol="sk-first",
            )
        ]
    original = parse_audit_report_json(data)
    clean = sanitize_report(original)
    assert type(clean) is model
    assert clean.schema_version == version + suffix
    assert "sk-first" not in clean.model_dump_json()
    assert original.scan_diagnostics.warnings == ["sk-first"]
    assert parse_audit_report_json(clean.model_dump_json()) == clean
    if version == "1.0":
        assert "audit_mode" not in clean.model_dump()
        assert "investigation_trace" not in clean.verdicts[0].model_dump()
    else:
        assert clean.verdicts[0].investigation_trace[0].line_range == (1, 2)


def test_write_and_round_trip(report: AuditReport, tmp_path: Path) -> None:
    output = tmp_path / "nested" / "result"
    paths = write_reports(report, output)
    run_dir = output / report.run_id
    assert paths == RenderedReportPaths(
        run_dir / "audit_report.json", run_dir / "audit_report.md", run_dir / "audit_report.html"
    )
    assert set(output.iterdir()) == {run_dir}
    assert set(run_dir.iterdir()) == {paths.json_path, paths.markdown_path, paths.html_path}
    document = paths.json_path.read_text(encoding="utf-8")
    parsed_doc = json.loads(document)
    assert len(parsed_doc) == 17
    assert parsed_doc["schema_version"] == report.schema_version
    assert parsed_doc["audit_mode"] == "agent"
    assert document == json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)
    assert AuditReport.model_validate_json(document) == report
    assert paths.markdown_path.read_text(encoding="utf-8") == render_markdown(report)
    assert paths.html_path.read_text(encoding="utf-8") == render_html(report)
    for text in (render_markdown(report), render_html(report)):
        assert "覆盖与异常警示" not in text


def test_priority_chain_checklist_and_billing(report: AuditReport) -> None:
    lower = report.verdicts[-1].model_copy(update={"finding_id": "second", "confidence": 0.72})
    report.verdicts.insert(0, lower)
    report.verdicts.extend(
        [
            _secondary("BUDGET_SKIPPED", "调用上限"),
            _secondary("LLM_ERROR", "模型未响应"),
        ]
    )
    page = render_html(report)
    for text in (render_markdown(report), page):
        assert text.index("0.98") < text.index("0.72") < text.index("其他条目明细")
        assert text.index("main.py:2-3") < text.index("read_item()") < text.index("show(item)")
        assert "item-NEEDS_REVIEW_UNVERIFIED" in text
        for term in (
            "run-123",
            "1.0",
            "0.1.0",
            "fixture-v2",
            "示例项目",
            "repo-123",
            "rules-123",
            "template-123",
            "view.py:7-7",
            "verified=true",
            "匹配引用",
            "人工按核对清单复核",
            "2 分钟是非核对清单",
            "格式是否一致？",
            "NO",
            "统一输入格式",
            "调用上限",
            "模型未响应",
            "已截断 是",
            "4 / 15",
            "mixed",
        ):
            assert term in text
        for key, value in [
            ("scan", 642),
            ("fast", 1234),
            ("strong", 5678),
            ("cache_hits", 21),
            ("cache_misses", 4),
            ("hallucination_rejected_count", 1),
            ("files_scanned", 11),
            ("entrypoints_count", 5),
            ("sources_count", 3),
            ("sinks_count", 2),
        ]:
            assert re.search(rf"{key}(?:：|</dt><dd>){value}\b", text)
    assert page.count("<details>") == 3
    for status in ("FALSE_POSITIVE", "BUDGET_SKIPPED", "LLM_ERROR"):
        group = page.split(f"<details><summary>{status}")[1].split("</details>")[0]
        assert f"item-{status}" in group
    assert not re.search(r"<(?:script|link|img|iframe)\b|https?://|url\(", page, re.I)


@pytest.mark.parametrize("status", ["PARTIAL", "TIMED_OUT", "INVALID_OUTPUT", "CONFIG_ERROR"])
def test_incomplete_empty_report(report: AuditReport, status: RunStatus, tmp_path: Path) -> None:
    report.run_status = status
    report.scan_diagnostics.run_status = status
    report.verdicts = []
    report.findings = []
    report.slices_summary = []
    report.rule_manifest = report.repo_fingerprint = None
    report.yasa_version = report.scan_diagnostics.yasa_version = None
    report.scan_diagnostics.files_scanned = None
    paths = write_reports(report, tmp_path)
    assert AuditReport.model_validate_json(paths.json_path.read_bytes()) == report
    for text in (render_markdown(report), render_html(report)):
        top = text.split("高置信条目")[0]
        assert "覆盖与异常警示" in top and status in top and "文件范围未知" in top
        assert "不能据此断定目标安全" in top
        assert re.search("files_scanned(?:：|</dt><dd>)未知", text)


def test_engine_error_with_log_only(report: AuditReport) -> None:
    report.run_status = report.scan_diagnostics.run_status = "ENGINE_ERROR"
    report.scan_diagnostics.yasa_exit_code = 17
    report.scan_diagnostics.log_excerpt = "Authorization: Bearer mock-credential\n读取失败"
    for text in (render_markdown(report), render_html(report)):
        top = text.split("高置信条目")[0]
        assert "引擎退出码 17" in top and "读取失败" in top
        assert "mock-credential" not in text and "Authorization" not in text


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("parse_failures", {"broken.py": "语法错误"}, "broken.py — 语法错误"),
        ("skipped_symlinks", {"link.py": "断裂"}, "link.py — 断裂"),
        ("timed_out", True, "扫描超时"),
        ("warnings", ["范围受限"], "范围受限"),
        ("budget_tripped", True, "预算熔断"),
    ],
)
def test_independent_warning_triggers(
    report: AuditReport, field: str, value: object, expected: str
) -> None:
    target = report.telemetry if field == "budget_tripped" else report.scan_diagnostics
    setattr(target, field, value)
    page = render_html(report)
    markdown = render_markdown(report)
    assert expected in page.split('<aside role="alert">')[1].split("</aside>")[0]
    assert expected in markdown.split("> **⚠ 覆盖与异常警示**")[1].split("\n\n")[0]


def test_escape_dynamic_text_and_fences(report: AuditReport) -> None:
    payload = "<script>alert(1)</script><img src=x onerror=alert(1)>"
    report.target_repo_name = payload
    report.findings[0].hops[0].file_path = payload
    report.findings[0].hops[0].snippet = f"first\n```\n{payload}"
    report.verdicts[-1].falsification_summary = payload
    report.verdicts[-1].evidence[0].symbol_or_quote = "nested ````` fence"
    report.verdicts.append(_secondary("LLM_ERROR", payload))
    report.scan_diagnostics.log_excerpt = "log\n````"
    report.scan_diagnostics.warnings.append("test\n# forged\n![image](file.png)")
    markdown = render_markdown(report)
    for text in (markdown, render_html(report)):
        assert "<script" not in text and "<img" not in text
        assert text.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 5
        assert text.count("&lt;img src=x onerror=alert(1)&gt;") >= 5
    assert "\n````\nfirst\n```\n" in markdown
    assert "\n``````\nnested ````` fence\n``````\n" in markdown
    assert "\n`````\nlog\n````\n`````\n" in markdown
    assert "\n# forged" not in markdown and "![image]" not in markdown


def test_redact_all_exports_without_mutation(report: AuditReport, tmp_path: Path) -> None:
    report.scan_diagnostics.log_excerpt = (
        "Authorization: Bearer demo.token+123= rejected\n"
        "api_key=demo-key unavailable\n"
        "Authorization: Token 'quoted credential' expired"
    )
    report.verdicts[-1].falsification_summary = "sk-test-secret-9999"
    report.verdicts.append(_secondary("LLM_ERROR", "error private-value"))
    report.scan_diagnostics.parse_failures = {"private-value.py": "one", "alias.py": "two"}
    report.playbook_hashes["X-Api-Key"] = "sensitive-header-value"
    report.findings[0].hops[1].snippet = """headers = {"Authorization": "Basic abcdef=="}"""
    extra = ["private", "private-value", "alias", ""]
    before = report.model_dump_json()
    sanitized = sanitize_report(report, extra_secrets=extra)
    paths = write_reports(report, tmp_path, extra_secrets=extra)
    assert report.model_dump_json() == before
    assert AuditReport.model_validate_json(paths.json_path.read_bytes()) == sanitized
    assert list(sanitized.scan_diagnostics.parse_failures.values()) == ["one", "two"]
    assert sanitized.verdicts[-1].error_reason == "error [REDACTED]"
    assert sanitized.scan_diagnostics.log_excerpt == (
        "[REDACTED] rejected\n[REDACTED] unavailable\n[REDACTED] expired"
    )
    for path in (paths.json_path, paths.markdown_path, paths.html_path):
        text = path.read_text(encoding="utf-8")
        assert "REDACTED" in text
        for secret in (
            "Authorization",
            "Bearer",
            "demo.token+123=",
            "api_key",
            "demo-key",
            "quoted credential",
            "sk-test-secret-9999",
            "private-value",
            "alias.py",
            "X-Api-Key",
            "sensitive-header-value",
            "Basic",
            "abcdef==",
        ):
            assert secret not in text
    assert render_html(report, extra_secrets=extra) == paths.html_path.read_text(encoding="utf-8")
    assert render_markdown(report, extra_secrets=extra) == paths.markdown_path.read_text(
        encoding="utf-8"
    )


def test_redaction_preserves_finding_associations(report: AuditReport) -> None:
    second = report.findings[0].model_copy(deep=True, update={"finding_id": "another"})
    second.hops[0].snippet = "different_source()"
    report.findings.append(second)
    report.verdicts.append(report.verdicts[-1].model_copy(update={"finding_id": "another"}))
    cleaned = sanitize_report(report, extra_secrets=["first", "another"])
    ids = [item.finding_id for item in cleaned.findings]
    assert len(set(ids)) == 2
    assert [item.finding_id for item in cleaned.verdicts[-2:]] == ids
    assert cleaned.slices_summary[0].finding_id == ids[0]
    for text in (render_markdown(cleaned), render_html(cleaned)):
        assert text.index("read_item()") < text.index("different_source()")


def test_write_error_preserves_status_and_hides_path(
    report: AuditReport, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    occupied = tmp_path / "private-path"
    occupied.write_text("occupied", encoding="utf-8")
    report.run_status = "PARTIAL"
    with pytest.raises(ReportWriteError, match="PARTIAL") as error:
        write_reports(report, occupied)
    assert isinstance(error.value, OSError)
    assert "private-path" not in str(error.value)
    assert occupied.read_text(encoding="utf-8") == "occupied"

    existing_run = tmp_path / report.run_id
    existing_run.mkdir()
    (existing_run / "audit_report.json").write_text("prior", encoding="utf-8")
    with pytest.raises(ReportWriteError, match="PARTIAL"):
        write_reports(report, tmp_path)
    assert (existing_run / "audit_report.json").read_text(encoding="utf-8") == "prior"

    real_replace = os.replace

    def fail_html(src, dst):
        if Path(dst).name == "audit_report.html":
            raise OSError("private-failure")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_html)
    fresh = report.model_copy(update={"run_id": "fresh-run"})
    with pytest.raises(ReportWriteError, match="audit_report.html"):
        write_reports(fresh, tmp_path)
    assert not (tmp_path / "fresh-run" / "audit_report.json").exists()
    assert not list((tmp_path / "fresh-run").glob("tmp*"))


def test_output_file_link_does_not_overwrite_target(report: AuditReport, tmp_path: Path) -> None:
    original = tmp_path / "original"
    original.write_text("unchanged", encoding="utf-8")
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (tmp_path / report.run_id).symlink_to(real_dir)
    with pytest.raises(ReportWriteError, match=report.run_status):
        write_reports(report, tmp_path)
    assert list(real_dir.iterdir()) == []

    link_root = tmp_path / "link_root"
    link_root.symlink_to(real_dir)
    with pytest.raises(ReportWriteError, match=report.run_status):
        write_reports(report, link_root)
    assert original.read_text(encoding="utf-8") == "unchanged"
    assert list(real_dir.iterdir()) == []
