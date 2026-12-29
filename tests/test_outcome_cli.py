"""CLI tests for per-run output directories, atomic JSON-last publishing, and 16 MiB notices."""

from __future__ import annotations

import json
import os
import shutil
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from yasasa.cli import REPORT_MAX_BYTES, app, execute_audit, execute_eval, execute_evolve
from yasasa.eval.models import (
    BaselineResult,
    BaselineResultV1,
    EvalReport,
    EvalReportV12,
    EvolutionRunReport,
    EvolutionRunReportV11,
    SplitMetrics,
)
from yasasa.models import (
    AuditReport,
    AuditReportV13,
    AuditVerdict,
    ChecklistItem,
    EvidenceCitation,
    NormalizedFinding,
    RunTelemetry,
    ScanDiagnostics,
    TraceHop,
    compute_finding_id,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _seed_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        "import os\ndef ping(host: str):\n    return os.system(host)\n",
        encoding="utf-8",
    )
    return repo


def _make_sim_audit_yasa(tmp_path: Path) -> Path:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "taint_flow_python_input",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///app/routes.py"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                        "sinkInfo": {"sinkRule": "os.system", "sinkLine": 3},
                        "properties": {
                            "checkerId": "taint_flow_python_input",
                            "entrypoint": {
                                "filePath": "app/routes.py",
                                "functionName": "ping",
                                "attribute": "HTTP",
                            },
                        },
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "file:///app/routes.py"
                                                        },
                                                        "region": {
                                                            "startLine": 3,
                                                            "snippet": {
                                                                "text": "    return os.system(host)"
                                                            },
                                                        },
                                                    }
                                                }
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ],
    }
    sarif_path = tmp_path / "audit.sarif"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    script = tmp_path / "sim_audit.py"
    script.write_text(
        "import json, pathlib, shutil, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        f"shutil.copyfile({str(sarif_path)!r}, out / 'report.sarif')\n"
        "(out / 'scan_summary.json').write_text(\n"
        "    json.dumps({'filesScanned': 1, 'findingsCount': 1})\n"
        ")\n",
        encoding="utf-8",
    )
    return script


def _mock_audit_handler(_req: httpx.Request) -> httpx.Response:
    payload = {
        "status": "HIGH_CONFIDENCE",
        "confidence": 0.95,
        "falsification_summary": "Confirmed unsanitized host passed to os.system.",
        "evidence": [
            {
                "file_path": "app/routes.py",
                "start_line": 3,
                "end_line": 3,
                "symbol_or_quote": "os.system(host)",
                "reason": "Direct command execution sink.",
            }
        ],
        "checklist": [
            {
                "question": "Is ping reachable from untrusted callers?",
                "file_path": "app/routes.py",
                "line": 2,
                "expected_if_vulnerable": "YES",
            }
        ],
        "remediation_suggestion": "Use subprocess.run without shell=True.",
    }
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
        },
    )


def test_consecutive_audit_runs_share_root_preserve_prior_and_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _seed_repo(tmp_path)
    sim = _make_sim_audit_yasa(tmp_path)
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "cache_path": str(tmp_path / "cache" / "gw.db"),
            }
        ),
        encoding="utf-8",
    )
    root = tmp_path / "reports_root"
    ids = iter(["0123456789abcdef", "abcdef0123456789"])
    monkeypatch.setattr(uuid, "uuid4", lambda: type("U", (), {"hex": next(ids) + "0" * 16})())

    code1, lines1, rep1 = execute_audit(
        repo,
        output_dir=root,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        transport=httpx.MockTransport(_mock_audit_handler),
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim), str(out)],
    )
    assert code1 == 0 and rep1 is not None and rep1.run_id == "0123456789abcdef"
    dir1 = root / "0123456789abcdef"
    assert (dir1 / "audit_report.json").is_file()
    assert (dir1 / "audit_report.md").is_file()
    assert (dir1 / "audit_report.html").is_file()
    assert str(dir1 / "audit_report.json") in "\n".join(lines1)

    fid = rep1.verdicts[0].finding_id
    assert (dir1 / "advisories" / f"{fid}.md").is_file()
    assert f"advisories/{fid}.md" in (dir1 / "audit_report.md").read_text(encoding="utf-8")
    assert f"advisories/{fid}.md" in (dir1 / "audit_report.html").read_text(encoding="utf-8")

    # Attach synthetic feedback to first run and ensure second run does not overwrite it
    fb1 = dir1 / "feedback.json"
    fb1_bytes = (
        b'{"schema_version":"1.0","run_id":"0123456789abcdef","helpful":true,'
        b'"decision":"acted","review_seconds":10,"external_feedback":null,"reason":null}\n'
    )
    fb1.write_bytes(fb1_bytes)
    first_json_bytes = (dir1 / "audit_report.json").read_bytes()

    code2, lines2, rep2 = execute_audit(
        repo,
        output_dir=root,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        transport=httpx.MockTransport(_mock_audit_handler),
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim), str(out)],
    )
    assert code2 == 0 and rep2 is not None and rep2.run_id == "abcdef0123456789"
    dir2 = root / "abcdef0123456789"
    assert set(root.iterdir()) == {dir1, dir2}
    assert str(dir2 / "audit_report.json") in "\n".join(lines2)
    assert (dir2 / "audit_report.json").is_file()
    assert (dir2 / "advisories" / f"{fid}.md").is_file()
    assert (dir1 / "audit_report.json").read_bytes() == first_json_bytes
    assert fb1.read_bytes() == fb1_bytes


def test_audit_symlink_root_and_run_dir_conflict_and_pre_json_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _seed_repo(tmp_path)
    sim = _make_sim_audit_yasa(tmp_path)
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump({"cache_path": str(tmp_path / "cache" / "c.db")}), encoding="utf-8"
    )

    # Symlink root rejected with exit 2 before pipeline runs
    real_root = tmp_path / "real_root"
    real_root.mkdir()
    link_root = tmp_path / "link_root"
    link_root.symlink_to(real_root)
    code_sym, _, rep_sym = execute_audit(
        repo,
        output_dir=link_root,
        config_path=cfg,
        base_dir=REPO_ROOT,
        offline=True,
        skip_binary_check=True,
    )
    assert code_sym == 2 and rep_sym is None and list(real_root.iterdir()) == []

    # Pre-existing run_dir rejected with exit 5 without touching existing files
    existing_id = "0123456789abcdef"
    (real_root / existing_id).mkdir()
    sentinel = real_root / existing_id / "audit_report.json"
    sentinel.write_text("prior-run", encoding="utf-8")
    monkeypatch.setattr(uuid, "uuid4", lambda: type("U", (), {"hex": existing_id + "0" * 16})())
    code_dup, _, _ = execute_audit(
        repo,
        output_dir=real_root,
        config_path=cfg,
        base_dir=REPO_ROOT,
        offline=True,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim), str(out)],
    )
    assert code_dup == 5
    assert sentinel.read_text(encoding="utf-8") == "prior-run"

    # Pre-JSON failure on audit_report.html exits 5 and leaves no audit_report.json
    new_id = "abcdef0123456789"
    monkeypatch.setattr(uuid, "uuid4", lambda: type("U", (), {"hex": new_id + "0" * 16})())
    real_replace = os.replace

    def fail_html(src, dst):
        if Path(dst).name == "audit_report.html":
            raise OSError("disk full")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_html)
    code_fail, _, _ = execute_audit(
        repo,
        output_dir=real_root,
        config_path=cfg,
        base_dir=REPO_ROOT,
        offline=True,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim), str(out)],
    )
    assert code_fail == 5
    assert not (real_root / new_id / "audit_report.json").exists()
    assert sentinel.read_text(encoding="utf-8") == "prior-run"


def _make_exact_size_audit(run_id: str, target_bytes: int) -> AuditReport:
    base = AuditReport(
        schema_version="1.2",
        audit_mode="agent",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        target_repo_name="repo",
        repo_fingerprint="fp",
        config_fingerprint="cfg",
        rule_manifest=None,
        playbook_hashes={},
        run_status="COMPLETED",
        scan_diagnostics=ScanDiagnostics(
            run_status="COMPLETED",
            yasa_exit_code=0,
            yasa_version="0.2.30-sim",
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures={},
            files_scanned=1,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=1,
            mem_limit_env_mb=512,
            timeout_seconds=60,
            timed_out=False,
            log_excerpt="x",
            warnings=[],
        ),
        findings=[
            NormalizedFinding(
                finding_id=compute_finding_id("a.py", "f", "a.py", 1, "r"),
                checker_id="taint_flow_python_input",
                rule_name="r",
                cwe_tag="CWE-78",
                entrypoint_file="a.py",
                entrypoint_func="f",
                entrypoint_attr="HTTP",
                sink_file="a.py",
                sink_line=1,
                hops=[TraceHop(file_path="a.py", start_line=1, end_line=1, snippet="s", role="S")],
            )
        ],
        slices_summary=[],
        verdicts=[
            AuditVerdict(
                finding_id=compute_finding_id("a.py", "f", "a.py", 1, "r"),
                status="FALSE_POSITIVE",
                confidence=0.9,
                falsification_summary="safe",
                model_used="m",
                evidence=[
                    EvidenceCitation(
                        file_path="a.py",
                        start_line=1,
                        end_line=1,
                        symbol_or_quote="s",
                        reason="r",
                        verified=True,
                    )
                ],
                checklist=[
                    ChecklistItem(
                        question="q?", file_path="a.py", line=1, expected_if_vulnerable="NO"
                    )
                ],
                verification_status="PASSED",
            )
        ],
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=0,
            llm_calls_limit=10,
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )
    rendered = json.dumps(base.model_dump(mode="json"), ensure_ascii=False, indent=2)
    delta = target_bytes - len(rendered.encode("utf-8"))
    assert delta > 0
    base.scan_diagnostics.log_excerpt = "x" * (1 + delta)
    check = json.dumps(base.model_dump(mode="json"), ensure_ascii=False, indent=2)
    assert len(check.encode("utf-8")) == target_bytes
    return base


def _make_exact_size_eval(run_id: str, target_bytes: int) -> EvalReport:
    m = SplitMetrics(
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
        total_cases=1,
        tp=1,
        fn=0,
        tn_patched=1,
        post_patch_fp=0,
        eval_error_count=0,
        budget_skipped_count=0,
        recall=1.0,
        precision=1.0,
        post_patch_fp_elimination_rate=1.0,
        f1=1.0,
        total_tokens=0,
        llm_calls_used=0,
    )
    base = EvalReport(
        schema_version="1.1",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="mock",
        dataset_name="ds",
        dataset_fingerprint="dfp",
        config_fingerprint="cfp",
        run_status="COMPLETED",
        total_tokens=0,
        total_llm_calls=0,
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
        warnings=["x"],
        baselines=[
            BaselineResult(
                tokens_by_tier={"fast": 0, "strong": 0},
                usage_status="none",
                cache_hits=0,
                cache_misses=0,
                baseline="pure_yasa_default",
                rule_bundle_hash="rh",
                playbook_hashes={},
                train=m,
                holdout=m,
                overall=m,
                case_outcomes=[],
                total_tokens=0,
                llm_calls_used=0,
            )
        ],
    )
    delta = target_bytes - len(base.model_dump_json(indent=2).encode("utf-8"))
    assert delta > 0
    base.warnings = ["x" * (1 + delta)]
    assert len(base.model_dump_json(indent=2).encode("utf-8")) == target_bytes
    return base


def _make_exact_size_evolution(run_id: str, target_bytes: int) -> EvolutionRunReport:
    m = SplitMetrics(
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
        total_cases=1,
        tp=1,
        fn=0,
        tn_patched=1,
        post_patch_fp=0,
        eval_error_count=0,
        budget_skipped_count=0,
        recall=1.0,
        precision=1.0,
        post_patch_fp_elimination_rate=1.0,
        f1=1.0,
        total_tokens=0,
        llm_calls_used=0,
    )
    b1 = BaselineResultV1(
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
        baseline="yasa_agent_round_0",
        rule_bundle_hash="rh",
        playbook_hashes={},
        train=m,
        holdout=m,
        overall=m,
        case_outcomes=[],
        total_tokens=0,
        llm_calls_used=0,
    )
    base = EvolutionRunReport(
        schema_version="1.0",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="mock",
        dataset_name="ds",
        dataset_fingerprint="dfp",
        config_fingerprint="cfp",
        run_status="COMPLETED",
        stop_reason="DRY_RUN_COMPLETE",
        dry_run=True,
        initial_baseline=b1,
        final_baseline=b1,
        rounds=[],
        upstream_leads=[],
        total_tokens=0,
        total_llm_calls=0,
        tokens_by_tier={"fast": 0, "strong": 0},
        usage_status="none",
        cache_hits=0,
        cache_misses=0,
        warnings=["x"],
    )
    delta = target_bytes - len(base.model_dump_json(indent=2).encode("utf-8"))
    assert delta > 0
    base.warnings = ["x" * (1 + delta)]
    assert len(base.model_dump_json(indent=2).encode("utf-8")) == target_bytes
    return base


def test_16mib_exact_and_plus_one_byte_publication_notices(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _seed_repo(tmp_path)
    ds = tmp_path / "ds"
    (ds / "t" / "pre" / "a").mkdir(parents=True)
    (ds / "t" / "post" / "a").mkdir(parents=True)
    (ds / "h" / "pre" / "a").mkdir(parents=True)
    (ds / "h" / "post" / "a").mkdir(parents=True)
    for p in (
        ds / "t" / "pre" / "a" / "f.py",
        ds / "t" / "post" / "a" / "f.py",
        ds / "h" / "pre" / "a" / "f.py",
        ds / "h" / "post" / "a" / "f.py",
    ):
        p.write_text("x = 1\n", encoding="utf-8")
    mpath = ds / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump(
            {
                "dataset_name": "ds",
                "cases": [
                    {
                        "case_id": "t",
                        "split": "train",
                        "cwe_tag": "CWE-78",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "t/pre",
                        "post_patch_ref": "t/post",
                        "target_file": "a/f.py",
                        "target_lines": [1, 1],
                    },
                    {
                        "case_id": "h",
                        "split": "holdout",
                        "cwe_tag": "CWE-78",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "h/pre",
                        "post_patch_ref": "h/post",
                        "target_file": "a/f.py",
                        "target_lines": [1, 1],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    from yasasa import cli as cli_mod

    # Audit: exact 16 MiB -> no notice; +1 byte -> notice, same exit code 0, full report kept
    for idx, (rid, size) in enumerate(
        [("0000000000000001", REPORT_MAX_BYTES), ("0000000000000002", REPORT_MAX_BYTES + 1)]
    ):
        rep = _make_exact_size_audit(rid, size)
        monkeypatch.setattr(cli_mod.AuditPipeline, "run", lambda _self, *_a, _r=rep, **_k: _r)
        code, lines, _ = execute_audit(
            repo, output_dir=tmp_path / "out_audit", base_dir=REPO_ROOT, offline=True
        )
        assert code == 0
        out_json = tmp_path / "out_audit" / rid / "audit_report.json"
        assert out_json.stat().st_size == size
        text = "\n".join(lines)
        if idx == 0:
            assert "16 MiB" not in text
        else:
            assert "16 MiB" in text and "feedback" in text and "stats" in text

    # Eval: exact 16 MiB vs +1 byte
    for idx, (rid, size) in enumerate(
        [("0000000000000003", REPORT_MAX_BYTES), ("0000000000000004", REPORT_MAX_BYTES + 1)]
    ):
        rep_e = _make_exact_size_eval(rid, size)
        monkeypatch.setattr(cli_mod, "run_benchmark_evaluation", lambda *_a, _r=rep_e, **_k: _r)
        code, lines, _ = execute_eval(
            mpath, output_dir=tmp_path / "out_eval", base_dir=REPO_ROOT, offline=True
        )
        assert code == 0
        out_json = tmp_path / "out_eval" / rid / "eval_report.json"
        assert out_json.stat().st_size == size
        text = "\n".join(lines)
        assert ("16 MiB" in text) == (idx == 1)

    # Evolve: exact 16 MiB vs +1 byte
    for idx, (rid, size) in enumerate(
        [("0000000000000005", REPORT_MAX_BYTES), ("0000000000000006", REPORT_MAX_BYTES + 1)]
    ):
        rep_v = _make_exact_size_evolution(rid, size)
        monkeypatch.setattr(cli_mod, "run_controlled_evolution", lambda *_a, _r=rep_v, **_k: _r)
        code, lines, _ = execute_evolve(
            mpath, output_dir=tmp_path / "out_evo", base_dir=REPO_ROOT, offline=True
        )
        assert code == 0
        out_json = tmp_path / "out_evo" / rid / "evolution_report.json"
        assert out_json.stat().st_size == size
        text = "\n".join(lines)
        assert ("16 MiB" in text) == (idx == 1)


@pytest.mark.parametrize("kind", ["audit", "eval", "evolve"])
@pytest.mark.parametrize("target_version", [False, True])
def test_elapsed_monotonic_clock_across_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, target_version: bool
) -> None:
    import time

    from yasasa import cli as cli_mod

    repo = _seed_repo(tmp_path)
    ds = tmp_path / "ds_elapsed"
    (ds / "t" / "pre" / "a").mkdir(parents=True)
    (ds / "t" / "post" / "a").mkdir(parents=True)
    (ds / "h" / "pre" / "a").mkdir(parents=True)
    (ds / "h" / "post" / "a").mkdir(parents=True)
    for p in (
        ds / "t" / "pre" / "a" / "f.py",
        ds / "t" / "post" / "a" / "f.py",
        ds / "h" / "pre" / "a" / "f.py",
        ds / "h" / "post" / "a" / "f.py",
    ):
        p.write_text("x = 1\n", encoding="utf-8")
    mpath = ds / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump(
            {
                "dataset_name": "ds_elapsed",
                "cases": [
                    {
                        "case_id": "t",
                        "split": "train",
                        "cwe_tag": "CWE-78",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "t/pre",
                        "post_patch_ref": "t/post",
                        "target_file": "a/f.py",
                        "target_lines": [1, 1],
                    },
                    {
                        "case_id": "h",
                        "split": "holdout",
                        "cwe_tag": "CWE-78",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "h/pre",
                        "post_patch_ref": "h/post",
                        "target_file": "a/f.py",
                        "target_lines": [1, 1],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    clock = [100_000_000_000]
    monkeypatch.setattr(time, "monotonic_ns", lambda: clock[0])

    json_writes: list[Path] = []
    display_done = False
    real_replace = os.replace

    def timed_replace(src, dst):
        nonlocal display_done
        dst_path = Path(dst)
        if dst_path.name.endswith(".json") and dst_path.name != "round.json":
            json_writes.append(dst_path)
            clock[0] += 5_000_000
        elif not display_done:
            display_done = True
            clock[0] += 200_000_000
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", timed_replace)

    if kind == "audit":
        base_audit = _make_exact_size_audit("0123456789abcdef", 10_000)
        rep_audit: Any = (
            AuditReportV13.model_validate(
                {**base_audit.model_dump(mode="json"), "schema_version": "1.3", "elapsed_ms": 0}
            )
            if target_version
            else base_audit
        )

        def fake_audit_run(_self, *_a, **_k):
            clock[0] += 1_000_000_000
            return rep_audit

        monkeypatch.setattr(cli_mod.AuditPipeline, "run", fake_audit_run)
        code, lines, _ = execute_audit(
            repo, output_dir=tmp_path / "out", base_dir=REPO_ROOT, offline=True
        )
        json_path = tmp_path / "out" / "0123456789abcdef" / "audit_report.json"
    elif kind == "eval":
        base_eval = _make_exact_size_eval("1122334455667788", 10_000)
        rep_eval: Any = (
            EvalReportV12.model_validate(
                {**base_eval.model_dump(mode="json"), "schema_version": "1.2", "elapsed_ms": 0}
            )
            if target_version
            else base_eval
        )

        def fake_eval_run(*_a, **_k):
            clock[0] += 1_000_000_000
            return rep_eval

        monkeypatch.setattr(cli_mod, "run_benchmark_evaluation", fake_eval_run)
        code, lines, _ = execute_eval(
            mpath, output_dir=tmp_path / "out", base_dir=REPO_ROOT, offline=True
        )
        json_path = tmp_path / "out" / "1122334455667788" / "eval_report.json"
    else:
        base_evo = _make_exact_size_evolution("abcdef0123456789", 10_000)
        rep_evo: Any = (
            EvolutionRunReportV11.model_validate(
                {**base_evo.model_dump(mode="json"), "schema_version": "1.1", "elapsed_ms": 0}
            )
            if target_version
            else base_evo
        )

        def fake_evo_run(*_a, **_k):
            clock[0] += 1_000_000_000
            return rep_evo

        monkeypatch.setattr(cli_mod, "run_controlled_evolution", fake_evo_run)
        code, lines, _ = execute_evolve(
            mpath, output_dir=tmp_path / "out", base_dir=REPO_ROOT, offline=True
        )
        json_path = tmp_path / "out" / "abcdef0123456789" / "evolution_report.json"

    assert code == 0
    assert json_writes == [json_path]
    assert "ElapsedMs=1205" in "\n".join(lines)
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    if target_version:
        assert parsed["elapsed_ms"] == 1200
        # Display files are published before the final measurement and must not show a placeholder.
        for ext in (".md", ".html"):
            view = json_path.with_suffix(ext).read_text(encoding="utf-8")
            assert "耗时 0 ms" not in view
            assert "运行耗时 elapsed_ms" not in view
    else:
        assert "elapsed_ms" not in parsed


def test_stats_cli_stdout_readonly_anomalies_deletion_and_flags(tmp_path: Path) -> None:
    from yasasa.outcomes import FeedbackRecord, save_feedback
    from yasasa.report import write_reports
    from yasasa.runner.staging import compute_directory_fingerprint

    cli = CliRunner()
    # Missing root argument & unsupported --json flag both exit 2
    assert cli.invoke(app, ["stats"]).exit_code == 2
    root = tmp_path / "reports"
    root.mkdir()
    assert cli.invoke(app, ["stats", str(root), "--json"]).exit_code == 2

    # 1. Attachment-only dir -> 0 runs, exit 0, zero writes
    att_dir = root / "0000000000000001"
    att_dir.mkdir()
    (att_dir / "audit_report.md").write_text("# attachment only\n", encoding="utf-8")
    before_att = compute_directory_fingerprint(root)
    res_att = cli.invoke(app, ["stats", str(root)])
    assert res_att.exit_code == 0
    assert "Valid runs: 0" in res_att.stdout
    assert "Anomalies: 0" in res_att.stdout
    assert compute_directory_fingerprint(root) == before_att

    # 2. Orphan feedback only -> 0 runs, 1 orphan_feedback anomaly, exit 2
    (att_dir / "feedback.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "run_id": "0000000000000001",
                "helpful": True,
                "decision": "acted",
                "review_seconds": 10,
                "external_feedback": None,
                "reason": None,
            }
        ),
        encoding="utf-8",
    )
    res_orphan = cli.invoke(app, ["stats", str(root)])
    assert res_orphan.exit_code == 2
    assert "Valid runs: 0" in res_orphan.stdout
    assert "orphan_feedback=1" in res_orphan.stdout
    assert "0000000000000001" not in res_orphan.output
    assert str(root) not in res_orphan.output

    # Clean orphan and test 1 vs 10 findings weight, invalid feedback, deletion, special files
    shutil.rmtree(att_dir)
    rep1 = _make_exact_size_audit("000000000000000a", 10_000)
    rep2 = _make_exact_size_audit("000000000000000b", 10_000)
    # Add 9 extra findings to rep2 (total 10 findings) to prove item count does not weight feedback
    extra_f = [
        rep2.findings[0].model_copy(update={"finding_id": f"{i:016x}"}) for i in range(10, 19)
    ]
    extra_v = [
        rep2.verdicts[0].model_copy(update={"finding_id": f"{i:016x}"}) for i in range(10, 19)
    ]
    rep2.findings.extend(extra_f)
    rep2.verdicts.extend(extra_v)
    rep3 = _make_exact_size_audit("000000000000000c", 10_000)

    write_reports(rep1, root)
    write_reports(rep2, root)
    write_reports(rep3, root)

    save_feedback(
        root,
        "000000000000000a",
        FeedbackRecord(
            schema_version="1.0",
            run_id="000000000000000a",
            helpful=True,
            decision="acted",
            review_seconds=30,
            external_feedback=None,
            reason=None,
        ),
    )
    save_feedback(
        root,
        "000000000000000b",
        FeedbackRecord(
            schema_version="1.0",
            run_id="000000000000000b",
            helpful=False,
            decision="no_action",
            review_seconds=90,
            external_feedback=None,
            reason="not_applicable",
        ),
    )

    before_valid = compute_directory_fingerprint(root)
    res_two = cli.invoke(app, ["stats", str(root)])
    assert res_two.exit_code == 0
    assert "Valid runs: 3" in res_two.stdout
    assert "Feedback coverage: 2/3" in res_two.stdout
    assert "Helpfulness rate: 1/2" in res_two.stdout
    assert "Action rate: 1/2" in res_two.stdout
    assert "samples=2 | median=60s" in res_two.stdout
    assert compute_directory_fingerprint(root) == before_valid

    # Corrupt feedback on run 3: coverage denominator stays 3 (1/3 valid after corrupting one)
    (root / "000000000000000b" / "feedback.json").write_text("{broken json", encoding="utf-8")
    res_corrupt_fb = cli.invoke(app, ["stats", str(root)])
    assert res_corrupt_fb.exit_code == 2
    coverage = "Feedback coverage: 1/3 | missing_feedback=1 | invalid_feedback=1"
    assert coverage in res_corrupt_fb.stdout

    # Delete run directory 000000000000000b -> immediately gone from stats without index/ledger
    shutil.rmtree(root / "000000000000000b")
    res_after_del = cli.invoke(app, ["stats", str(root)])
    assert res_after_del.exit_code == 0
    assert "Valid runs: 2" in res_after_del.stdout
    assert "Feedback coverage: 1/2" in res_after_del.stdout

    # Special files (FIFO), symlinks, and duplicate/conflicting reports -> exit 2, never echo path
    fifo_dir = root / "000000000000000d"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "audit_report.json")
    sym_dir = root / "000000000000000e"
    sym_dir.symlink_to(tmp_path)
    res_anom = cli.invoke(app, ["stats", str(root)])
    assert res_anom.exit_code == 2
    assert "Valid runs: 2" in res_anom.stdout
    assert "link_or_special_files=2" in res_anom.stdout
    assert str(tmp_path) not in res_anom.output


def test_stats_limits_10001_candidate_dirs_and_unreadable_root(tmp_path: Path) -> None:
    cli = CliRunner()
    assert cli.invoke(app, ["stats", str(tmp_path / "missing")]).exit_code == 2

    sym_root = tmp_path / "sym_root"
    real_root = tmp_path / "real_root"
    real_root.mkdir()
    sym_root.symlink_to(real_root)
    assert cli.invoke(app, ["stats", str(sym_root)]).exit_code == 2

    big_root = tmp_path / "big_root"
    big_root.mkdir()
    for i in range(10_000):
        (big_root / f"{i:016x}").mkdir()
    res_ok = cli.invoke(app, ["stats", str(big_root)])
    assert res_ok.exit_code == 0
    assert "Valid runs: 0" in res_ok.stdout

    (big_root / f"{10_000:016x}").mkdir()
    res_over = cli.invoke(app, ["stats", str(big_root)])
    assert res_over.exit_code == 2
    assert "STATS_INCOMPLETE" in res_over.output
    assert "Valid runs:" not in res_over.output


def test_cross_module_default_publication_feedback_stats_and_version_promotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import yasasa.outcomes as outcomes_mod
    from yasasa.eval.reporting import write_eval_reports, write_evolution_reports
    from yasasa.report import write_reports

    # 1. Seed repo + CVE-pair manifest + deterministic simulated YASA (no real engine/network)
    repo = _seed_repo(tmp_path)
    sim_audit = _make_sim_audit_yasa(tmp_path)

    ds = tmp_path / "ds_e2e"
    for cid in ("t1", "h1"):
        for phase in ("pre", "post"):
            d = ds / cid / phase / "app"
            d.mkdir(parents=True)
            (d / "routes.py").write_text(
                "import os\ndef ping(x):\n    return os.system(x)\n"
                if phase == "pre"
                else "def ping(x):\n    return 'safe'\n",
                encoding="utf-8",
            )
    manifest = ds / "manifest.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "dataset_name": "e2e_outcomes",
                "cases": [
                    {
                        "case_id": "t1",
                        "split": "train",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "t1/pre",
                        "post_patch_ref": "t1/post",
                        "target_file": "app/routes.py",
                        "target_lines": [2, 3],
                    },
                    {
                        "case_id": "h1",
                        "split": "holdout",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "h1/pre",
                        "post_patch_ref": "h1/post",
                        "target_file": "app/routes.py",
                        "target_lines": [2, 3],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    sim_exp = tmp_path / "sim_exp.py"
    sim_exp.write_text(
        "import json, pathlib, sys\n"
        "src, _rule, out = map(pathlib.Path, sys.argv[1:4])\n"
        "text = (src / 'app' / 'routes.py').read_text(encoding='utf-8')\n"
        "results = []\n"
        "if 'os.system(' in text:\n"
        "    loc = {\n"
        "        'physicalLocation': {\n"
        "            'artifactLocation': {'uri': 'file:///app/routes.py'},\n"
        "            'region': {\n"
        "                'startLine': 3,\n"
        "                'endLine': 3,\n"
        "                'snippet': {'text': 'return os.system(x)'},\n"
        "            },\n"
        "        }\n"
        "    }\n"
        "    results.append({\n"
        "        'ruleId': 'CWE-78:CommandInjection',\n"
        "        'entrypoint': {\n"
        "            'filePath': '/app/routes.py',\n"
        "            'functionName': 'ping',\n"
        "            'attribute': 'HTTP',\n"
        "        },\n"
        "        'sinkInfo': {\n"
        "            'sinkRule': 'os.system',\n"
        "            'sinkAttribute': ['CWE-78:CommandInjection'],\n"
        "        },\n"
        "        'locations': [loc],\n"
        "        'codeFlows': [{\n"
        "            'threadFlows': [\n"
        "                {'locations': [{'location': {'message': {'text': 'S'}, **loc}}]}\n"
        "            ]\n"
        "        }],\n"
        "    })\n"
        "(out / 'report.sarif').write_text(\n"
        "    json.dumps({'version': '2.1.0', 'runs': [{'results': results}]})\n"
        ")\n"
        "(out / 'scan_summary.json').write_text(\n"
        "    json.dumps({'filesScanned': 1, 'findingsCount': len(results)})\n"
        ")\n",
        encoding="utf-8",
    )

    audit_cfg = tmp_path / "audit_cfg.yaml"
    audit_cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "cache_path": str(tmp_path / "cache" / "audit.db"),
            }
        ),
        encoding="utf-8",
    )
    exp_cfg = tmp_path / "exp_cfg.yaml"
    exp_cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "proposer_mode": "deterministic",
                "cache_path": str(tmp_path / "cache" / "eval.db"),
            }
        ),
        encoding="utf-8",
    )
    evo_cfg = tmp_path / "evo_cfg.yaml"
    evo_cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "proposer_mode": "deterministic",
                "cache_path": str(tmp_path / "cache" / "evolve.db"),
            }
        ),
        encoding="utf-8",
    )

    def exp_handler(_req: httpx.Request) -> httpx.Response:
        payload = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.94,
            "falsification_summary": "Direct os.system sink.",
            "evidence": [
                {
                    "file_path": "app/routes.py",
                    "start_line": 3,
                    "end_line": 3,
                    "symbol_or_quote": "os.system",
                    "reason": "Sink",
                }
            ],
            "checklist": [],
            "remediation_suggestion": "Use subprocess list.",
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 40, "completion_tokens": 20, "total_tokens": 60},
            },
        )

    shared_root = tmp_path / "shared_root"
    c_a, lines_a, rep_a = execute_audit(
        repo,
        output_dir=shared_root,
        config_path=audit_cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_audit_handler),
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_audit), str(out)],
    )
    c_e, lines_e, rep_e = execute_eval(
        manifest,
        output_dir=shared_root,
        config_path=exp_cfg,
        baselines=("pure_yasa_default", "yasa_agent_round_0"),
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(exp_handler),
        skip_binary_check=True,
        command_builder=lambda s, r, out: [sys.executable, str(sim_exp), str(s), str(r), str(out)],
    )
    c_v, lines_v, rep_v = execute_evolve(
        manifest,
        output_dir=shared_root,
        config_path=evo_cfg,
        max_rounds=1,
        dry_run=True,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(exp_handler),
        skip_binary_check=True,
        command_builder=lambda s, r, out: [sys.executable, str(sim_exp), str(s), str(r), str(out)],
    )
    assert c_a == 0 and rep_a is not None and rep_a.schema_version == "1.2"
    assert c_e == 0 and rep_e is not None and rep_e.schema_version == "1.1"
    assert c_v == 0 and rep_v is not None and rep_v.schema_version == "1.0"
    assert (
        rep_a.telemetry.llm_calls_used > 0
        and rep_e.total_llm_calls > 0
        and rep_v.total_llm_calls > 0
    )
    assert all("ElapsedMs=" in "\n".join(ls) for ls in (lines_a, lines_e, lines_v))

    # 2. Submit 3 feedbacks via CLI against the shared root and summarize with stats
    cli = CliRunner()
    assert (
        cli.invoke(
            app,
            [
                "feedback",
                rep_a.run_id,
                "--root",
                str(shared_root),
                "--helpful",
                "yes",
                "--decision",
                "acted",
                "--review-seconds",
                "30",
            ],
        ).exit_code
        == 0
    )
    assert (
        cli.invoke(
            app,
            [
                "feedback",
                rep_e.run_id,
                "--root",
                str(shared_root),
                "--helpful",
                "yes",
                "--decision",
                "no_action",
                "--reason",
                "duplicate",
                "--review-seconds",
                "90",
            ],
        ).exit_code
        == 0
    )
    assert (
        cli.invoke(
            app,
            [
                "feedback",
                rep_v.run_id,
                "--root",
                str(shared_root),
                "--helpful",
                "unknown",
                "--decision",
                "pending",
            ],
        ).exit_code
        == 0
    )

    res_stats = cli.invoke(app, ["stats", str(shared_root)])
    assert res_stats.exit_code == 0
    expected_calls = rep_a.telemetry.llm_calls_used + rep_e.total_llm_calls + rep_v.total_llm_calls
    expected_tokens = (
        sum(rep_a.telemetry.tokens_by_tier.values()) + rep_e.total_tokens + rep_v.total_tokens
    )
    assert "Valid runs: 3 (audit=1, eval=1, evolve=1)" in res_stats.stdout
    assert "Feedback coverage: 3/3" in res_stats.stdout
    assert "Helpfulness rate: 2/2" in res_stats.stdout
    assert "Action rate: 1/2" in res_stats.stdout
    assert "samples=2 | median=60s" in res_stats.stdout
    assert f"actual: runs=3, calls={expected_calls}, tokens={expected_tokens}" in res_stats.stdout

    # 3. Reject disabled target versions, drafts, older versions, and type mismatches
    ver_root = tmp_path / "version_checks"
    a13 = AuditReportV13.model_validate(
        {
            **rep_a.model_dump(mode="json"),
            "schema_version": "1.3",
            "run_id": "a000000000000001",
            "elapsed_ms": 1200,
        }
    )
    a12_draft = rep_a.model_copy(
        update={"schema_version": "1.2-draft", "run_id": "a000000000000002"}
    )
    e12 = EvalReportV12.model_validate(
        {
            **rep_e.model_dump(mode="json"),
            "schema_version": "1.2",
            "run_id": "e000000000000001",
            "elapsed_ms": 1200,
        }
    )
    ev11 = EvolutionRunReportV11.model_validate(
        {
            **rep_v.model_dump(mode="json"),
            "schema_version": "1.1",
            "run_id": "f000000000000001",
            "elapsed_ms": 1200,
        }
    )
    write_reports(a13, ver_root)
    write_reports(a12_draft, ver_root)
    write_eval_reports(e12, ver_root)
    write_evolution_reports(ev11, ver_root)

    # Type mismatch: EvalReport 1.1 written as audit_report.json
    mismatch_dir = ver_root / "b000000000000001"
    mismatch_dir.mkdir()
    (mismatch_dir / "audit_report.json").write_text(
        rep_e.model_copy(update={"run_id": "b000000000000001"}).model_dump_json(),
        encoding="utf-8",
    )

    for bad_rid in (
        "a000000000000001",
        "a000000000000002",
        "e000000000000001",
        "f000000000000001",
        "b000000000000001",
    ):
        assert (
            cli.invoke(
                app,
                [
                    "feedback",
                    bad_rid,
                    "--root",
                    str(ver_root),
                    "--helpful",
                    "yes",
                    "--decision",
                    "acted",
                ],
            ).exit_code
            == 2
        )
        assert not (ver_root / bad_rid / "feedback.json").exists()

    res_ver_stats = cli.invoke(app, ["stats", str(ver_root)])
    assert res_ver_stats.exit_code == 2
    assert "Valid runs: 0" in res_ver_stats.stdout
    assert "invalid_reports=5" in res_ver_stats.stdout

    # 4. Simulate formal promotion of AuditReport 1.3 only (keeps 1.2; eval 1.2/evolve 1.1 rejected)
    write_reports(rep_a.model_copy(update={"run_id": "a000000000000003"}), ver_root)
    monkeypatch.setitem(
        outcomes_mod.DEFAULT_ENABLED_REPORT_VERSIONS,
        "audit",
        frozenset({"1.2", "1.3"}),
    )
    assert (
        cli.invoke(
            app,
            [
                "feedback",
                "a000000000000001",
                "--root",
                str(ver_root),
                "--helpful",
                "yes",
                "--decision",
                "acted",
            ],
        ).exit_code
        == 0
    )
    assert (
        cli.invoke(
            app,
            [
                "feedback",
                "e000000000000001",
                "--root",
                str(ver_root),
                "--helpful",
                "yes",
                "--decision",
                "acted",
            ],
        ).exit_code
        == 2
    )
    res_promoted = cli.invoke(app, ["stats", str(ver_root)])
    assert (
        res_promoted.exit_code == 2
    )  # remaining unpromoted/draft/mismatch still counted as anomalies
    assert "Valid runs: 2 (audit=2)" in res_promoted.stdout
    assert "Feedback coverage: 1/2" in res_promoted.stdout
    assert "invalid_reports=4" in res_promoted.stdout
