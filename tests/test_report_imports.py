"""Isolated-process verification that report reading/rendering loads no execution components."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_COMMON_ISOLATION_PRELUDE = """
import importlib.abc
import os
import socket
import sys
from pathlib import Path

BLOCKED_PREFIXES = {blocked!r}


class _Blocker(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        for prefix in BLOCKED_PREFIXES:
            if fullname == prefix or fullname.startswith(prefix + "."):
                raise ImportError(f"Blocked execution module import: {{fullname}}")
        return None


sys.meta_path.insert(0, _Blocker())

def _blocked_network(*_args, **_kwargs):
    raise RuntimeError("Network access is blocked in pure report reading")

socket.socket = _blocked_network
socket.create_connection = _blocked_network
os.system = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("os.system blocked"))
os.popen = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("os.popen blocked"))
if hasattr(os, "fork"):
    os.fork = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("os.fork blocked"))
"""


def _run_isolated(tmp_path: Path, blocked: tuple[str, ...], body: str) -> None:
    empty_cwd = tmp_path / "empty_cwd"
    empty_cwd.mkdir(exist_ok=True)
    script = _COMMON_ISOLATION_PRELUDE.format(blocked=blocked) + "\n" + body
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=empty_cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert list(empty_cwd.iterdir()) == []


def _audit_payload(*, version: str = "1.2", elapsed_ms: int | None = None) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": version,
        "audit_mode": "agent",
        "run_id": "0123456789abcdef",
        "created_at": "2026-12-28T00:00:00Z",
        "app_version": "0.1.0",
        "yasa_version": "0.2.30-sim",
        "target_repo_name": "demo-repo",
        "repo_fingerprint": "repo-fp",
        "config_fingerprint": "cfg-fp",
        "rule_manifest": {"rule_files": ["rules.json"], "rule_bundle_hash": "rule-hash"},
        "playbook_hashes": {"critic": "pb-hash"},
        "run_status": "PARTIAL",
        "scan_diagnostics": {
            "run_status": "PARTIAL",
            "yasa_exit_code": 0,
            "yasa_version": "0.2.30-sim",
            "excluded_dirs": ["tests"],
            "skipped_symlinks": {},
            "parse_failures": {"app/broken.py": "syntax error"},
            "files_scanned": 5,
            "entrypoints_count": 2,
            "sources_count": 1,
            "sinks_count": 1,
            "mem_limit_env_mb": 512,
            "timeout_seconds": 120,
            "timed_out": False,
            "log_excerpt": "",
            "warnings": ["partial coverage"],
        },
        "findings": [
            {
                "finding_id": "fedcba9876543210",
                "checker_id": "taint_flow_python_input",
                "rule_name": "cmd",
                "cwe_tag": "CWE-78:CommandInjection",
                "entrypoint_file": "app/routes.py",
                "entrypoint_func": "ping",
                "entrypoint_attr": "HTTP",
                "sink_file": "app/helper.py",
                "sink_line": 7,
                "sink_rule": "os.system",
                "hops": [
                    {
                        "file_path": "app/helper.py",
                        "start_line": 7,
                        "end_line": 7,
                        "snippet": "os.system(cmd)",
                        "role": "SINK",
                    }
                ],
            }
        ],
        "slices_summary": [],
        "verdicts": [
            {
                "finding_id": "fedcba9876543210",
                "status": "HIGH_CONFIDENCE",
                "confidence": 0.92,
                "falsification_summary": "Verified unsanitized sink.",
                "remediation_suggestion": "Use allowlist.",
                "model_used": "strong-m",
                "evidence": [
                    {
                        "file_path": "app/helper.py",
                        "start_line": 7,
                        "end_line": 7,
                        "symbol_or_quote": "os.system(cmd)",
                        "reason": "Direct sink",
                        "verified": True,
                    }
                ],
                "checklist": [
                    {
                        "question": "Is route public?",
                        "file_path": "app/routes.py",
                        "line": 3,
                        "expected_if_vulnerable": "YES",
                    }
                ],
                "verification_status": "PASSED",
                "hallucination_rejected": False,
                "investigation_trace": [],
            }
        ],
        "telemetry": {
            "stage_timings_ms": {"SCAN": 120},
            "llm_calls_used": 3,
            "llm_calls_limit": 20,
            "tokens_by_tier": {"fast": 300, "strong": 700},
            "usage_status": "actual",
            "cache_hits": 1,
            "cache_misses": 2,
            "hallucination_rejected_count": 0,
            "budget_tripped": False,
        },
    }
    if elapsed_ms is not None:
        payload["elapsed_ms"] = elapsed_ms
    return payload


def test_audit_report_isolated_reading_and_rendering(tmp_path: Path) -> None:
    blocked = (
        "yasasa.cli",
        "yasasa.config",
        "yasasa.runner",
        "yasasa.pipeline",
        "yasasa.gateway",
        "yasasa.tools",
        "yasasa.agent",
        "yasasa.slicer",
        "yasasa.jsts_lexer",
        "yasasa.artifacts",
        "yasasa.languages",
        "yasasa.eval",
        "yasasa.rsi",
        "yasasa.report._disclosure",
        "httpx",
        "typer",
        "yaml",
        "sqlite3",
        "subprocess",
    )
    sample = _audit_payload(version="1.2")
    diag_sample = _audit_payload(version="1.2")
    diag_sample["run_status"] = "TIMED_OUT"
    diag_sample["yasa_version"] = None
    diag_sample["repo_fingerprint"] = None
    diag_sample["rule_manifest"] = None
    diag_sample["scan_diagnostics"] = {
        **diag_sample["scan_diagnostics"],  # type: ignore[dict-item]
        "run_status": "TIMED_OUT",
        "yasa_exit_code": None,
        "yasa_version": None,
        "files_scanned": None,
        "entrypoints_count": None,
        "sources_count": None,
        "sinks_count": None,
        "timed_out": True,
        "log_excerpt": "Authorization: Bearer mock-cred-123\n<script>alert(1)</script>",
        "warnings": ["sk-mock-secret-999"],
    }
    diag_sample["verdicts"] = [
        {
            "finding_id": "fedcba9876543210",
            "status": "NEEDS_REVIEW_UNVERIFIED",
            "confidence": 0.4,
            "falsification_summary": "Citation rejected; sk-mock-secret-999",
            "remediation_suggestion": None,
            "model_used": "strong-m",
            "evidence": [],
            "checklist": [],
            "verification_status": "FAILED",
            "hallucination_rejected": True,
            "investigation_trace": [],
        }
    ]

    script = f"""
import json
from yasasa.models import parse_audit_report_json
from yasasa.report import render_html, render_markdown, sanitize_report
from yasasa.security import RedactionError, Redactor

sample = json.loads({json.dumps(sample)!r})
parsed = parse_audit_report_json(json.dumps(sample))
cleaned = sanitize_report(parsed)
assert parse_audit_report_json(cleaned.model_dump_json()) == cleaned
md = render_markdown(cleaned)
html = render_html(cleaned)
for text in (md, html):
    for token in (
        "0123456789abcdef",
        "PARTIAL",
        "agent",
        "300",
        "700",
        "3 / 20",
        "不能据此断定目标安全",
    ):
        assert token in text
assert "<script" not in html.lower()
assert "http://" not in html.lower() and "https://" not in html.lower()

diag_raw = json.loads({json.dumps(diag_sample)!r})
diag = parse_audit_report_json(json.dumps(diag_raw))
d_md = render_markdown(diag)
d_html = render_html(diag)
for text in (d_md, d_html):
    assert "TIMED_OUT" in text
    assert "未知" in text
    assert "NEEDS_REVIEW_UNVERIFIED" in text
    assert "mock-cred-123" not in text
    assert "sk-mock-secret-999" not in text
    assert "<script>alert(1)</script>" not in text
assert "HIGH_CONFIDENCE（0）" in d_md
assert "HIGH_CONFIDENCE（0）" in d_html

# Invalid version or missing field stops without leaking sensitive body
bad_body = json.dumps({{"schema_version": "9.9", "secret_body": "SENSITIVE_BODY_LEAK"}})
try:
    parse_audit_report_json(bad_body)
    raise AssertionError("Should fail unknown version")
except ValueError as exc:
    assert "SENSITIVE_BODY_LEAK" not in str(exc)

missing_field = dict(sample)
missing_field.pop("run_id")
try:
    parse_audit_report_json(missing_field)
    raise AssertionError("Should fail missing field")
except Exception as exc:
    assert "0123456789abcdef" not in str(exc)

# Redaction failure stops cleanly without returning partial body or leaking secrets
orig_text = Redactor.text
def boom(self, value):
    raise RedactionError("redaction-aborted")
Redactor.text = boom
try:
    for fn in (sanitize_report, render_markdown, render_html):
        try:
            fn(parsed)
            raise AssertionError("Expected RedactionError")
        except RedactionError as exc:
            assert "os.system" not in str(exc)
finally:
    Redactor.text = orig_text
"""
    _run_isolated(tmp_path, blocked, script)


def _split_metrics(*, f1: float = 0.75) -> dict[str, object]:
    return {
        "tokens_by_tier": {"fast": 100, "strong": 200},
        "usage_status": "actual",
        "cache_hits": 1,
        "cache_misses": 2,
        "total_cases": 2,
        "tp": 1,
        "fn": 1,
        "tn_patched": 2,
        "post_patch_fp": 0,
        "eval_error_count": 0,
        "budget_skipped_count": 0,
        "recall": 0.5,
        "precision": 1.0,
        "post_patch_fp_elimination_rate": 1.0,
        "f1": f1,
        "total_tokens": 300,
        "llm_calls_used": 2,
    }


def _eval_payload(*, version: str = "1.1", elapsed_ms: int | None = None) -> dict[str, object]:
    m = _split_metrics()
    payload: dict[str, object] = {
        "schema_version": version,
        "run_id": "1122334455667788",
        "created_at": "2026-12-28T00:00:00Z",
        "app_version": "0.1.0",
        "yasa_version": "0.2.30-sim",
        "dataset_name": "offline_ds",
        "dataset_fingerprint": "ds-fp",
        "config_fingerprint": "cfg-fp",
        "run_status": "PARTIAL",
        "total_tokens": 1500,
        "total_llm_calls": 4,
        "tokens_by_tier": {"fast": 500, "strong": 1000},
        "usage_status": "mixed",
        "cache_hits": 2,
        "cache_misses": 4,
        "warnings": ["Authorization: Bearer mock-cred-123", "<script>alert(1)</script>"],
        "baselines": [
            {
                "tokens_by_tier": {"fast": 500, "strong": 1000},
                "usage_status": "mixed",
                "cache_hits": 2,
                "cache_misses": 4,
                "baseline": "yasa_agent_locator",
                "rule_bundle_hash": "rule-hash",
                "playbook_hashes": {"critic": "pb-hash"},
                "train": m,
                "holdout": m,
                "overall": m,
                "case_outcomes": [
                    {
                        "case_id": "c1",
                        "split": "train",
                        "cwe_tag": "CWE-78",
                        "pre_patch_status": "TP",
                        "post_patch_status": "TN_PATCHED",
                        "pre_run_status": "COMPLETED",
                        "post_run_status": "COMPLETED",
                        "matched_pre_finding_ids": ["f1"],
                        "matched_post_finding_ids": [],
                        "tokens_used": 300,
                        "cache_hits": 1,
                        "notes": ["sk-mock-secret-999"],
                        "language": "typescript",
                    }
                ],
                "total_tokens": 1500,
                "llm_calls_used": 4,
            }
        ],
    }
    if elapsed_ms is not None:
        payload["elapsed_ms"] = elapsed_ms
    return payload


def _evolution_payload(*, version: str = "1.0", elapsed_ms: int | None = None) -> dict[str, object]:
    m = _split_metrics()
    baseline_v1 = {
        "tokens_by_tier": {"fast": 500, "strong": 1000},
        "usage_status": "actual",
        "cache_hits": 2,
        "cache_misses": 4,
        "baseline": "yasa_agent_round_0",
        "rule_bundle_hash": "rule-hash",
        "playbook_hashes": {"critic": "pb-hash"},
        "train": m,
        "holdout": m,
        "overall": m,
        "case_outcomes": [
            {
                "case_id": "c1",
                "split": "train",
                "cwe_tag": "CWE-78",
                "pre_patch_status": "TP",
                "post_patch_status": "TN_PATCHED",
                "pre_run_status": "COMPLETED",
                "post_run_status": "COMPLETED",
                "matched_pre_finding_ids": ["f1"],
                "matched_post_finding_ids": [],
                "tokens_used": 300,
                "cache_hits": 1,
                "notes": ["sk-mock-secret-999"],
            }
        ],
        "total_tokens": 1500,
        "llm_calls_used": 4,
    }
    payload: dict[str, object] = {
        "schema_version": version,
        "run_id": "8877665544332211",
        "created_at": "2026-12-28T00:00:00Z",
        "app_version": "0.1.0",
        "yasa_version": None,
        "dataset_name": "offline_ds",
        "dataset_fingerprint": "ds-fp",
        "config_fingerprint": "cfg-fp",
        "run_status": "COMPLETED",
        "stop_reason": "DRY_RUN_COMPLETE",
        "dry_run": True,
        "initial_baseline": baseline_v1,
        "final_baseline": baseline_v1,
        "rounds": [
            {
                "tokens_by_tier": {"fast": 500, "strong": 1000},
                "usage_status": "actual",
                "cache_hits": 1,
                "cache_misses": 2,
                "round_index": 1,
                "attributions": [],
                "candidate_patch": None,
                "decision": "NO_CANDIDATE",
                "decision_reason": "Authorization: Bearer mock-cred-123",
                "committed": False,
                "before_rule_hash": "rule-hash",
                "after_rule_hash": "rule-hash",
                "before_playbook_hashes": {"critic": "pb-hash"},
                "after_playbook_hashes": {"critic": "pb-hash"},
                "train_metrics": None,
                "holdout_metrics": None,
                "tokens_used": 1500,
                "llm_calls_used": 4,
            }
        ],
        "upstream_leads": [],
        "total_tokens": 1500,
        "total_llm_calls": 4,
        "tokens_by_tier": {"fast": 500, "strong": 1000},
        "usage_status": "actual",
        "cache_hits": 2,
        "cache_misses": 4,
        "warnings": ["<script>alert(1)</script>"],
    }
    if elapsed_ms is not None:
        payload["elapsed_ms"] = elapsed_ms
    return payload


_EVAL_BLOCKED = (
    "yasasa.cli",
    "yasasa.config",
    "yasasa.runner",
    "yasasa.pipeline",
    "yasasa.gateway",
    "yasasa.tools",
    "yasasa.agent",
    "yasasa.slicer",
    "yasasa.jsts_lexer",
    "yasasa.artifacts",
    "yasasa.languages",
    "yasasa.eval.config",
    "yasasa.eval.dataset",
    "yasasa.eval.baselines",
    "yasasa.eval.scorer",
    "yasasa.rsi",
    "yasasa.report._disclosure",
    "httpx",
    "typer",
    "yaml",
    "sqlite3",
    "subprocess",
)


def test_eval_report_isolated_reading_and_rendering(tmp_path: Path) -> None:
    sample = _eval_payload(version="1.1")
    script = f"""
import json
from yasasa.eval import parse_eval_report_json
from yasasa.eval.reporting import render_eval_html, render_eval_markdown, sanitize_eval_report
from yasasa.security import RedactionError, Redactor

raw = json.loads({json.dumps(sample)!r})
parsed = parse_eval_report_json(json.dumps(raw))
cleaned = sanitize_eval_report(parsed)
assert parse_eval_report_json(cleaned.model_dump_json()) == cleaned
md = render_eval_markdown(cleaned)
html = render_eval_html(cleaned)
for text in (md, html):
    for token in ("1122334455667788", "PARTIAL", "1500", "4"):
        assert token in text
    assert "mock-cred-123" not in text
    assert "sk-mock-secret-999" not in text
assert "<svg" in html and "<script" not in html.lower()
assert "http://" not in html.lower() and "https://" not in html.lower()

bad = json.dumps({{"schema_version": "9.9", "secret_body": "SENSITIVE_EVAL_BODY"}})
try:
    parse_eval_report_json(bad)
    raise AssertionError("Should fail unknown EvalReport version")
except ValueError as exc:
    assert "SENSITIVE_EVAL_BODY" not in str(exc)

orig_text = Redactor.text
Redactor.text = lambda self, v: (_ for _ in ()).throw(RedactionError("aborted"))
try:
    for fn in (sanitize_eval_report, render_eval_markdown, render_eval_html):
        try:
            fn(parsed)
            raise AssertionError("Expected RedactionError")
        except RedactionError as exc:
            assert "1122334455667788" not in str(exc)
finally:
    Redactor.text = orig_text
"""
    _run_isolated(tmp_path, _EVAL_BLOCKED, script)


def test_evolution_report_isolated_reading_and_rendering(tmp_path: Path) -> None:
    sample = _evolution_payload(version="1.0")
    script = f"""
import json
from yasasa.eval import EvolutionRunReport
from yasasa.eval.reporting import (
    render_evolution_html,
    render_evolution_markdown,
    sanitize_evolution_report,
)
from yasasa.security import RedactionError, Redactor

raw = json.loads({json.dumps(sample)!r})
parsed = EvolutionRunReport.model_validate_json(json.dumps(raw))
cleaned = sanitize_evolution_report(parsed)
assert EvolutionRunReport.model_validate_json(cleaned.model_dump_json()) == cleaned
md = render_evolution_markdown(cleaned)
html = render_evolution_html(cleaned)
for text in (md, html):
    for token in ("8877665544332211", "COMPLETED", "1500", "4", "NO_CANDIDATE", "缺失"):
        assert token in text
    assert "mock-cred-123" not in text
    assert "sk-mock-secret-999" not in text
assert "<svg" in html and "<script" not in html.lower()
assert "http://" not in html.lower() and "https://" not in html.lower()

orig_text = Redactor.text
Redactor.text = lambda self, v: (_ for _ in ()).throw(RedactionError("aborted"))
try:
    for fn in (sanitize_evolution_report, render_evolution_markdown, render_evolution_html):
        try:
            fn(parsed)
            raise AssertionError("Expected RedactionError")
        except RedactionError as exc:
            assert "8877665544332211" not in str(exc)
finally:
    Redactor.text = orig_text
"""
    _run_isolated(tmp_path, _EVAL_BLOCKED, script)


def test_target_versions_isolated_reading_and_rendering(tmp_path: Path) -> None:
    audit_13 = _audit_payload(version="1.3", elapsed_ms=1200)
    audit_script = f"""
import json
from yasasa.models import AuditReportV13, parse_audit_report_json
from yasasa.report import render_html, render_markdown, sanitize_report

parsed = parse_audit_report_json(json.dumps(json.loads({json.dumps(audit_13)!r})))
assert type(parsed) is AuditReportV13
cleaned = sanitize_report(parsed)
assert parse_audit_report_json(cleaned.model_dump_json()) == cleaned
assert cleaned.elapsed_ms == 1200
md = render_markdown(cleaned)
html = render_html(cleaned)
for text in (md, html):
    for token in ("0123456789abcdef", "PARTIAL", "agent", "1200", "300", "700"):
        assert token in text
"""
    _run_isolated(
        tmp_path,
        (*_EVAL_BLOCKED, "yasasa.eval"),
        audit_script,
    )

    eval_12 = _eval_payload(version="1.2", elapsed_ms=1200)
    eval_script = f"""
import json
from yasasa.eval import EvalReportV12, parse_eval_report_json
from yasasa.eval.reporting import render_eval_html, render_eval_markdown, sanitize_eval_report

parsed = parse_eval_report_json(json.dumps(json.loads({json.dumps(eval_12)!r})))
assert type(parsed) is EvalReportV12
cleaned = sanitize_eval_report(parsed)
assert parse_eval_report_json(cleaned.model_dump_json()) == cleaned
assert cleaned.elapsed_ms == 1200
for text in (render_eval_markdown(cleaned), render_eval_html(cleaned)):
    for token in ("1122334455667788", "PARTIAL", "1200", "1500"):
        assert token in text
"""
    _run_isolated(tmp_path, _EVAL_BLOCKED, eval_script)

    evo_11 = _evolution_payload(version="1.1", elapsed_ms=1200)
    evo_script = f"""
import json
from yasasa.eval import EvolutionRunReportV11, parse_evolution_report_json
from yasasa.eval.reporting import (
    render_evolution_html,
    render_evolution_markdown,
    sanitize_evolution_report,
)

parsed = parse_evolution_report_json(json.dumps(json.loads({json.dumps(evo_11)!r})))
assert type(parsed) is EvolutionRunReportV11
cleaned = sanitize_evolution_report(parsed)
assert parse_evolution_report_json(cleaned.model_dump_json()) == cleaned
assert cleaned.elapsed_ms == 1200
for text in (render_evolution_markdown(cleaned), render_evolution_html(cleaned)):
    for token in ("8877665544332211", "COMPLETED", "1200", "1500"):
        assert token in text
"""
    _run_isolated(tmp_path, _EVAL_BLOCKED, evo_script)


def test_eval_public_lazy_config_exports_preserved_and_write_checks_preserved(
    tmp_path: Path,
) -> None:
    from yasasa.eval import ExperimentSettings, load_experiment_config
    from yasasa.report import ReportWriteError, write_reports

    assert ExperimentSettings.__name__ == "ExperimentSettings"
    assert callable(load_experiment_config)

    target = tmp_path / "repo"
    target.mkdir()
    sample = _audit_payload(version="1.2")
    from yasasa.models import parse_audit_report_json

    rep = parse_audit_report_json(sample)
    with pytest.raises(ReportWriteError, match="非法输出目录"):
        write_reports(rep, target / "out", target_dir=target)


def test_caseboard_schemas_isolated_leaf_import(tmp_path: Path) -> None:
    blocked = (
        "yasasa.pipeline",
        "yasasa.gateway",
        "yasasa.runner",
        "yasasa.tools",
        "yasasa.cli",
    )
    script = """
from yasasa.caseboard import CASEBOARD_SCHEMA_VERSION, CaseboardReport, CaseboardStore
from yasasa.caseboard.schemas import AnchorRef, HypothesisRecord, serialize_caseboard

assert CASEBOARD_SCHEMA_VERSION == "caseboard_v1"
rep = CaseboardReport(run_id="0123456789abcdef")
assert rep.schema_version == "caseboard_v1"
assert CaseboardStore(run_id="0123456789abcdef").to_report() == rep
early = HypothesisRecord(
    id="0000000000000001",
    depth=0,
    title="Skipped on early stop",
    vuln_class="CWE-78",
    origin="yasa",
    planner_tier="medium",
    priority=50,
    status="DROPPED_EARLY_STOP",
    drop_reason="Stopped after 3 consecutive DISPROVED hypotheses",
    attacker_premise="p",
    expected_failure="e",
    seed_files=["app/a.py"],
    seed_anchors=[AnchorRef(file_path="app/a.py", line_start=1, line_end=1)],
    dedup_file="app/a.py",
    dedup_symbol=None,
    dedup_line_bucket=0,
)
rep_early = CaseboardReport(
    run_id="0123456789abcdef",
    early_stopped=True,
    hypotheses=[early],
)
assert CaseboardReport.model_validate_json(serialize_caseboard(rep_early), strict=True) == rep_early
assert AnchorRef is not None and HypothesisRecord is not None
"""
    _run_isolated(tmp_path, blocked, script)
