import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from yasasa import __version__
from yasasa.config import Endpoint, Settings, load_config, load_doctor_config
from yasasa.models import (
    AuditReport,
    AuditReportV1,
    AuditReportV11,
    AuditVerdict,
    ChecklistItem,
    ContextSlice,
    EvidenceCitation,
    NormalizedFinding,
    RuleManifest,
    RunStatus,
    RunTelemetry,
    ScanDiagnostics,
    ToolTraceStep,
    TraceHop,
    combined_sha256,
    compute_finding_id,
    export_audit_report_json_schema,
    export_audit_report_v11_json_schema,
    parse_audit_report_json,
    parse_line_range_tuple,
)


@pytest.fixture(autouse=True)
def isolate_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in os.environ:
        if key.upper().startswith("YASASA_"):
            monkeypatch.delenv(key)


def test_report_schema() -> None:
    schema = export_audit_report_json_schema()
    assert json.loads(json.dumps(schema)) == schema
    assert set(schema["properties"]) == {
        "schema_version",
        "audit_mode",
        "run_id",
        "created_at",
        "app_version",
        "yasa_version",
        "target_repo_name",
        "repo_fingerprint",
        "config_fingerprint",
        "rule_manifest",
        "playbook_hashes",
        "run_status",
        "scan_diagnostics",
        "findings",
        "slices_summary",
        "verdicts",
        "telemetry",
    }
    version = schema["properties"]["schema_version"]
    assert version["default"] == "1.2"
    assert version["enum"] == ["1.2", "1.2-draft"]
    assert "ContextSlice" not in schema["$defs"]
    assert len(schema["required"]) == 15
    schema_file = (
        Path(__file__).resolve().parent.parent
        / "artifacts"
        / "schemas"
        / "audit_report_v1.1.schema.json"
    )
    assert (
        json.loads(schema_file.read_text(encoding="utf-8")) == export_audit_report_v11_json_schema()
    )


def test_v1_historical_vs_v11_parsing_and_tool_trace() -> None:
    r11 = AuditReportV11.model_validate(_report("COMPLETED").model_dump(exclude={"schema_version"}))
    assert r11.schema_version == "1.1"
    v1_payload = r11.model_dump(mode="json", exclude={"audit_mode"})
    v1_payload["schema_version"] = "1.0"
    for f in v1_payload["findings"]:
        f.pop("sink_rule", None)
    for v in v1_payload["verdicts"]:
        v.pop("investigation_trace", None)
    v1 = AuditReportV1.model_validate(v1_payload)
    assert isinstance(v1, AuditReportV1)
    assert "audit_mode" not in v1.model_dump()
    parsed_v1 = parse_audit_report_json(v1.model_dump_json())
    assert isinstance(parsed_v1, AuditReportV1)
    assert not hasattr(parsed_v1, "audit_mode")

    parsed_v11 = parse_audit_report_json(r11.model_dump_json())
    assert isinstance(parsed_v11, AuditReportV11)
    assert parsed_v11.schema_version == "1.1"
    assert parsed_v11.audit_mode == "agent"

    step = ToolTraceStep(
        step_index=1,
        tool_name="read_symbol_definition",
        target_path="app/custom_runtime.py",
        line_range=(1, 10),
        symbol="shell_exec_tool",
        ok=True,
        status_code="OK",
        item_count=1,
        elapsed_ms=5,
    )
    assert step.line_range == (1, 10)
    with pytest.raises(ValidationError):
        ToolTraceStep(
            step_index=1,
            tool_name="read_file_lines",
            line_range=(10, 5),
            ok=True,
            status_code="OK",
            elapsed_ms=1,
        )


@pytest.mark.parametrize("name", ["search_code", "locate_code_context"])
def test_trace_contract_boundaries(name: str) -> None:
    report = _report("PARTIAL")
    assert report.schema_version == "1.2"
    step = ToolTraceStep(
        step_index=1, tool_name=name, ok=True, status_code="OK", elapsed_ms=1, line_range="2-10"
    )
    report.verdicts[0].investigation_trace.append(step)
    assert step.line_range == (2, 10)
    data = report.model_dump(mode="json")
    for version in ("1.2", "1.2-draft"):
        parsed = parse_audit_report_json(json.dumps(data | {"schema_version": version}).encode())
        assert type(parsed) is AuditReport
        assert parsed.verdicts[0].investigation_trace == [step]
    for version in ("1.1", "1.1-draft"):
        with pytest.raises(ValidationError, match="tool_name"):
            parse_audit_report_json(data | {"schema_version": version})
    with pytest.raises(ValidationError, match="audit_mode"):
        parse_audit_report_json(data | {"schema_version": "1.0"})
    data["verdicts"][0]["investigation_trace"][0]["line_range"] = "2-10"
    with pytest.raises(ValidationError, match="line_range"):
        parse_audit_report_json(data)
    with pytest.raises(ValidationError, match="line_range"):
        AuditReport.model_validate_json(json.dumps(data))
    for invalid in ({}, {"schema_version": "9.9"}, {"schema_version": []}):
        with pytest.raises(ValueError, match="schema_version"):
            parse_audit_report_json(invalid)
    with pytest.raises(ValidationError, match="elapsed_ms"):
        parse_audit_report_json(data | {"schema_version": "1.3"})


def test_parse_line_range_tuple() -> None:
    assert parse_line_range_tuple("L0002-L0010") == (2, 10)
    assert parse_line_range_tuple((3, 3)) == (3, 3)
    for invalid in (None, "x", "1-", "0-2", "10-2", "1-2-3", (True, 2), (3, 1)):
        assert parse_line_range_tuple(invalid) is None


def test_endpoint_reasoning_effort_and_doctor_mixed_yaml(tmp_path: Path) -> None:
    ep_default = Endpoint(base_url="http://127.0.0.1:3425/v1", model="m")
    assert "reasoning_effort" not in ep_default.public_dict()
    ep_low = Endpoint(base_url="http://127.0.0.1:3425/v1", model="m", reasoning_effort="low")
    assert ep_low.public_dict()["reasoning_effort"] == "low"
    with pytest.raises(ValidationError) as exc:
        Endpoint(base_url="http://127.0.0.1:3425/v1", model="m", extra_body={"auth": "secret-val"})  # type: ignore[call-arg]
    assert "secret-val" not in str(exc.value)

    mixed = tmp_path / "mixed.yaml"
    mixed.write_text(
        "fast:\n  - {base_url: 'http://127.0.0.1:3425/v1', model: luna, reasoning_effort: low}\n"
        "max_readonly_calls_per_turn: 6\nenable_fast_locator: true\nlocator_max_steps: 2\n"
        "eval_max_llm_calls: 80\nevolve_max_total_tokens: 400000\n",
        encoding="utf-8",
    )
    doc_settings = load_doctor_config(mixed, environ={})
    assert doc_settings.fast[0].reasoning_effort == "low"
    assert doc_settings.allow_external_source_transfer is False
    assert doc_settings.max_readonly_calls_per_turn == 6
    assert doc_settings.enable_fast_locator is True
    assert doc_settings.locator_max_steps == 2

    bad = tmp_path / "bad.yaml"
    bad.write_text("unknown_flag: 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown configuration field"):
        load_doctor_config(bad, environ={})
    bad.write_text("eval_max_llm_calls: 10\nlocator_max_steps: true\n", encoding="utf-8")
    with pytest.raises(ValueError, match="locator_max_steps"):
        load_doctor_config(bad, environ={})


def test_strict_settings_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("YASASA_MAX_READONLY_CALLS_PER_TURN", "16")
    monkeypatch.setenv("YASASA_ENABLE_FAST_LOCATOR", "1")
    monkeypatch.setenv("YASASA_LOCATOR_MAX_STEPS", "6")
    config = load_config(cli={"enable_fast_locator": None, "locator_max_steps": 1})
    assert config.max_readonly_calls_per_turn == 16
    assert config.enable_fast_locator is True
    assert config.locator_max_steps == 1
    monkeypatch.setenv("YASASA_ENABLE_FAST_LOCATOR", "yes")
    with pytest.raises(ValueError, match="ENABLE_FAST_LOCATOR"):
        load_config()
    assert load_config(cli={"enable_fast_locator": False}).enable_fast_locator is False


@pytest.mark.parametrize(
    "key,limit", [("max_readonly_calls_per_turn", 16), ("locator_max_steps", 6)]
)
def test_strict_settings_limits(key: str, limit: int) -> None:
    for value in (0, limit + 1, True, 1.0, "1"):
        with pytest.raises(ValidationError, match=key):
            Settings(**{key: value})
    with pytest.raises(ValidationError, match="enable_fast_locator"):
        Settings(enable_fast_locator=1)


def _report(status: RunStatus) -> AuditReport:
    failed = status == "CONFIG_ERROR"
    partial = status == "PARTIAL"
    version = None if failed else "fixture"
    diagnostics = ScanDiagnostics(
        run_status="CONFIG_ERROR" if failed else "COMPLETED",
        yasa_exit_code=None if failed else 0,
        yasa_version=version,
        excluded_dirs=[],
        skipped_symlinks={},
        parse_failures={},
        files_scanned=None if failed else 1,
        entrypoints_count=None,
        sources_count=None,
        sinks_count=None,
        mem_limit_env_mb=512,
        timeout_seconds=120,
        timed_out=False,
        log_excerpt="",
        warnings=["missing configuration"] if failed else [],
    )
    telemetry = RunTelemetry(
        stage_timings_ms={},
        llm_calls_used=0,
        llm_calls_limit=0,
        tokens_by_tier={},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
        hallucination_rejected_count=0,
        budget_tripped=partial,
    )
    report = AuditReport(
        run_id="test",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        app_version=__version__,
        yasa_version=version,
        target_repo_name="sample",
        repo_fingerprint=None if failed else "r",
        config_fingerprint=Settings().config_fingerprint(),
        rule_manifest=None if failed else RuleManifest(rule_files=[], rule_bundle_hash="h"),
        playbook_hashes={},
        run_status=status,
        scan_diagnostics=diagnostics,
        findings=[],
        slices_summary=[],
        verdicts=[],
        telemetry=telemetry,
    )
    if partial:
        fid = compute_finding_id("a.py", "f", "b.py", 3, "sample")
        report.findings.append(
            NormalizedFinding(
                finding_id=fid,
                checker_id="sample",
                rule_name="sample",
                cwe_tag="",
                entrypoint_file="a.py",
                entrypoint_func="f",
                entrypoint_attr="",
                sink_file="b.py",
                sink_line=3,
                hops=[],
            )
        )
        report.verdicts.append(
            AuditVerdict(
                finding_id=fid,
                status="BUDGET_SKIPPED",
                error_reason="budget",
                verification_status="NOT_APPLICABLE",
                evidence=[],
                checklist=[],
            )
        )
    return report


@pytest.mark.parametrize("status", ["COMPLETED", "PARTIAL", "CONFIG_ERROR"])
def test_report_round_trip(status: RunStatus) -> None:
    report = _report(status)
    restored = AuditReport.model_validate_json(report.model_dump_json())
    assert restored == report
    if status == "CONFIG_ERROR":
        assert restored.yasa_version is restored.scan_diagnostics.files_scanned is None
        assert restored.rule_manifest is restored.repo_fingerprint is None
        assert restored.scan_diagnostics.warnings
    elif status == "PARTIAL":
        assert restored.scan_diagnostics.run_status == "COMPLETED"
        assert restored.verdicts[0].confidence is None


def test_report_metadata() -> None:
    data = _report("COMPLETED").model_dump()
    data["created_at"] = "2026-01-01T08:00:00+08:00"
    assert AuditReport.model_validate(data).created_at.isoformat() == "2026-01-01T00:00:00+00:00"
    with pytest.raises(ValidationError, match="created_at"):
        AuditReport.model_validate(data | {"created_at": "2026-01-01T08:00:00"})
    with pytest.raises(ValidationError, match="yasa_version"):
        AuditReport.model_validate(data | {"yasa_version": "other"})


def test_report_excludes_full_slice() -> None:
    context = ContextSlice(
        finding_id="item",
        files_included=[],
        char_count=3,
        estimated_tokens=1,
        compression_ratio=1,
        truncated=False,
        fallback_mode="ast",
        notes=[],
        snippet_blocks=["abc"],
    )
    report = _report("COMPLETED")
    report.slices_summary.append(context)
    assert "snippet_blocks" not in report.model_dump_json()


@pytest.mark.parametrize("status", ["LLM_ERROR", "BUDGET_SKIPPED"])
def test_missing_results_remain_null(status: str) -> None:
    data = dict(
        finding_id="item",
        status=status,
        evidence=[],
        checklist=[],
        verification_status="NOT_APPLICABLE",
    )
    for reason in (None, "", "   "):
        with pytest.raises(ValidationError, match="error_reason"):
            AuditVerdict.model_validate(data | {"error_reason": reason})
    result = AuditVerdict.model_validate(data | {"error_reason": "unavailable"})
    for field in ("confidence", "falsification_summary", "remediation_suggestion", "model_used"):
        assert result.model_dump()[field] is None


def test_high_confidence_requires_complete_verified_record() -> None:
    data: dict[str, Any] = dict(
        finding_id="item",
        status="HIGH_CONFIDENCE",
        confidence=0.9,
        model_used="fixture",
        verification_status="PASSED",
        falsification_summary="reviewed",
        evidence=[],
        checklist=[],
        remediation_suggestion="review configuration",
    )
    assert AuditVerdict.model_validate(data).confidence == 0.9
    for key in ("confidence", "falsification_summary", "remediation_suggestion", "model_used"):
        with pytest.raises(ValidationError, match=key):
            AuditVerdict.model_validate(data | {key: None})
    for status in ("FAILED", "NOT_APPLICABLE"):
        with pytest.raises(ValidationError, match="verification_status"):
            AuditVerdict.model_validate(data | {"verification_status": status})


@pytest.mark.parametrize(("start", "end"), [(0, 2), (2, 1), (1, 0)])
def test_line_ranges(start: int, end: int) -> None:
    with pytest.raises(ValidationError):
        TraceHop(file_path="x", start_line=start, end_line=end, snippet="", role="")
    with pytest.raises(ValidationError):
        EvidenceCitation(
            file_path="x", start_line=start, end_line=end, symbol_or_quote="", reason=""
        )


def test_one_based_lines() -> None:
    with pytest.raises(ValidationError):
        ChecklistItem(question="?", file_path="x", line=0, expected_if_vulnerable="YES")
    with pytest.raises(ValidationError, match="sink_line"):
        NormalizedFinding.model_validate(
            _report("PARTIAL").findings[0].model_dump() | {"sink_line": 0}
        )


def test_json_hashing() -> None:
    expected = hashlib.sha256('["甲.py","f","b.py",3,"sample"]'.encode()).hexdigest()
    assert compute_finding_id("甲.py", "f", "b.py", 3, "sample") == expected[:16]
    assert compute_finding_id("甲.py", "f", "b.py", 4, "sample") != expected[:16]
    assert combined_sha256("a|b", "c") != combined_sha256("a", "b|c")
    assert combined_sha256({"b": 1, "a": 2}) == combined_sha256({"a": 2, "b": 1})


def test_priority_per_field(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text(
        "max_llm_calls: 8\nmax_total_tokens: 2000\nslice_max_chars: 9000\n"
        "strong:\n  - {model: example, base_url: 'http://localhost:3425/v1'}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("YASASA_MAX_LLM_CALLS", "10")
    monkeypatch.setenv("YASASA_MAX_TOTAL_TOKENS", "3000")
    settings = load_config(path, cli={"max_llm_calls": 0, "max_total_tokens": None})
    assert settings.max_llm_calls == 0
    assert settings.max_total_tokens == 3000
    assert settings.slice_max_chars == 9000
    assert settings.slice_max_func_lines == 120
    assert settings.strong[0].api_key is None
    assert settings.yasa_mem_limit_delta_mb == 512
    assert settings.yasa_timeout_seconds == 120
    assert settings.uast4py_path == settings.yasa_path.parent / "deps/uast4py"


def test_exclusions_and_cache(tmp_path: Path) -> None:
    assert {"tests", "test", "docs", ".venv", "__pycache__"} <= set(Settings().excluded_dirs)
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    settings = Settings(excluded_dirs=(), cache_path=link / "cache.db")
    assert set(settings.excluded_dirs) == {".git", ".yasa-cache"}
    with pytest.raises(ValueError, match="outside"):
        settings.cache_path_for(target)
    assert settings.cache_path_for(tmp_path / "other") == target / "cache.db"
    with pytest.raises(ValidationError, match="slice_max_chars"):
        Settings(slice_max_chars=12_001)


def test_config_fingerprint() -> None:
    def config(secret: str, model: str = "primary") -> Settings:
        endpoint = {
            "base_url": f"http://user:{secret}@localhost/v1?token={secret}#{secret}",
            "api_key": secret,
            "headers": {"Authorization": f"Bearer {secret}"},
            "params": {"private": secret},
            "model": model,
        }
        return load_config(
            cli={"fast": [endpoint, endpoint | {"model": "backup"}], "strong": [endpoint]}
        )

    settings = config("mock-secret")
    assert [ep.model for ep in settings.fast] == ["primary", "backup"]
    assert settings.fast[0].api_key is not None
    assert settings.fast[0].api_key.get_secret_value() == "mock-secret"
    assert settings.redacted_dict()["strong"] == [
        {"model": "primary", "base_url": "http://localhost/v1"}
    ]
    for output in (
        repr(settings),
        settings.model_dump_json(),
        json.dumps(settings.redacted_dict()),
    ):
        for token in ("mock-secret", "Authorization", "api_key", "Bearer"):
            assert token not in output
    assert settings.config_fingerprint() == config("different").config_fingerprint()
    assert settings.config_fingerprint() != config("mock-secret", "changed").config_fingerprint()


def test_endpoint_overrides_replace_complete_lists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text(
        "fast: [{base_url: 'https://example.org/v1', model: yaml, api_key: dummy}]\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("YASASA_YAML_PATH", str(path))
    assert load_config().fast[0].model == "yaml"
    monkeypatch.setenv(
        "YASASA_FAST", '[{"base_url":"https://example.org/v1","model":"env","api_key":"demo"}]'
    )
    assert load_config().fast[0].model == "env"
    local = {"base_url": "http://localhost:3425/v1", "model": "local"}
    settings = load_config(cli={"fast": [local]})
    assert settings.fast[0].api_key is None
    assert settings.redacted_dict()["fast"] == [local]


@pytest.mark.parametrize("content", ["[", "- invalid", "max_total_tokens: -1", "unknown: 2"])
def test_invalid_yaml_or_settings(tmp_path: Path, content: str) -> None:
    path = tmp_path / "settings.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)


def test_language_profiles_detection_and_default_exclusions(tmp_path: Path) -> None:
    from yasasa.languages import (
        detect_target_language,
        normalize_language_choice,
        resolve_language_profile,
    )

    assert normalize_language_choice("typescript") == "javascript"
    assert normalize_language_choice("TS") == "javascript"
    assert normalize_language_choice("py") == "python"
    with pytest.raises(ValueError):
        normalize_language_choice("ruby")

    s = load_config(cli={"language": "typescript"})
    assert s.language == "javascript"
    for excl in ("__tests__", "node_modules", "dist", "build", ".next", "coverage"):
        assert excl in s.excluded_dirs

    ts_repo = tmp_path / "ts_repo"
    (ts_repo / "src").mkdir(parents=True)
    (ts_repo / "node_modules" / "pkg").mkdir(parents=True)
    (ts_repo / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (ts_repo / "src" / "util.tsx").write_text("export const y = 2;\n", encoding="utf-8")
    (ts_repo / "node_modules" / "pkg" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (ts_repo / "node_modules" / "pkg" / "b.py").write_text("x = 2\n", encoding="utf-8")
    (ts_repo / "node_modules" / "pkg" / "c.py").write_text("x = 3\n", encoding="utf-8")

    lang, counts = detect_target_language(ts_repo)
    assert lang == "javascript"
    assert counts == {"python": 0, "javascript": 2}
    prof, _ = resolve_language_profile("auto", ts_repo)
    assert prof.name == "javascript"
    assert prof.requires_uast4py is False
    assert prof.default_checker_id == "taint_flow_js_input"


def test_critic_max_steps_default_8_and_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert Settings().critic_max_steps == 8
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text("critic_max_steps: 6\n", encoding="utf-8")
    s_yaml = load_config(cfg)
    assert s_yaml.critic_max_steps == 6
    assert s_yaml.config_fingerprint() != Settings().config_fingerprint()

    monkeypatch.setenv("YASASA_CRITIC_MAX_STEPS", "7")
    assert load_config(cfg).critic_max_steps == 7
    assert load_config(cfg, cli={"critic_max_steps": 10}).critic_max_steps == 10


def test_rule_overlay_include_entrypoints_strict_bool_precedence_and_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert Settings().rule_overlay_include_entrypoints is False
    mixed_cfg = tmp_path / "mixed_ep.yaml"
    mixed_cfg.write_text(
        "rule_overlay_mode: auto\nrule_overlay_include_entrypoints: true\neval_max_llm_calls: 40\n",
        encoding="utf-8",
    )
    assert load_doctor_config(mixed_cfg, environ={}).rule_overlay_include_entrypoints is True

    cfg = tmp_path / "audit_ep.yaml"
    cfg.write_text(
        "rule_overlay_mode: auto\nrule_overlay_include_entrypoints: true\n",
        encoding="utf-8",
    )
    assert (
        load_config(
            cfg, cli={"rule_overlay_include_entrypoints": None}
        ).rule_overlay_include_entrypoints
        is True
    )
    assert (
        load_config(
            cfg, cli={"rule_overlay_include_entrypoints": False}
        ).rule_overlay_include_entrypoints
        is False
    )

    monkeypatch.setenv("YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS", "1")
    assert load_config().rule_overlay_include_entrypoints is True
    monkeypatch.setenv("YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS", "0")
    assert load_config(cfg).rule_overlay_include_entrypoints is False
    monkeypatch.setenv("YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS", "yes")
    with pytest.raises(ValueError, match="RULE_OVERLAY_INCLUDE_ENTRYPOINTS"):
        load_config()

    monkeypatch.delenv("YASASA_RULE_OVERLAY_INCLUDE_ENTRYPOINTS", raising=False)
    for bad_val in (1, "true", "yes"):
        with pytest.raises((ValidationError, ValueError)):
            Settings(rule_overlay_include_entrypoints=bad_val)  # type: ignore[arg-type]
    bad_yaml = tmp_path / "bad_ep.yaml"
    bad_yaml.write_text("rule_overlay_include_entrypoints: 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="rule_overlay_include_entrypoints"):
        load_doctor_config(bad_yaml, environ={})
