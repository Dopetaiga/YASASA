"""CLI tests for yasa-agent feedback entry, validation, interactive/script parity (Task 3.2/3.3)."""

from __future__ import annotations

import io
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yasa_agent.cli import app, execute_audit, execute_feedback
from yasa_agent.eval import EvalReport
from yasa_agent.eval.models import BaselineResult, SplitMetrics
from yasa_agent.eval.reporting import write_eval_reports
from yasa_agent.models import (
    AuditReport,
    AuditVerdict,
    ChecklistItem,
    EvidenceCitation,
    NormalizedFinding,
    RunTelemetry,
    ScanDiagnostics,
    compute_finding_id,
)
from yasa_agent.outcomes import (
    FEEDBACK_MAX_BYTES,
    REPORT_MAX_BYTES,
    parse_feedback_json,
    summarize_outcomes,
)
from yasa_agent.report import render_html, render_markdown, write_reports

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = CliRunner()


def _sample_audit(run_id: str = "0123456789abcdef", *, findings_count: int = 0) -> AuditReport:
    findings = []
    verdicts = []
    for i in range(findings_count):
        fid = compute_finding_id("app/a.py", f"f{i}", "app/b.py", i + 1, "CWE-78")
        findings.append(
            NormalizedFinding(
                finding_id=fid,
                checker_id="taint_flow_python_input",
                rule_name="r",
                cwe_tag="CWE-78",
                entrypoint_file="app/a.py",
                entrypoint_func=f"f{i}",
                entrypoint_attr="HTTP",
                sink_file="app/b.py",
                sink_line=i + 1,
                hops=[],
            )
        )
        verdicts.append(
            AuditVerdict(
                finding_id=fid,
                status="HIGH_CONFIDENCE",
                confidence=0.9,
                falsification_summary="Verified.",
                remediation_suggestion="Fix.",
                model_used="m",
                evidence=[
                    EvidenceCitation(
                        file_path="app/b.py",
                        start_line=i + 1,
                        end_line=i + 1,
                        symbol_or_quote="os.system",
                        reason="Sink",
                        verified=True,
                    )
                ],
                checklist=[
                    ChecklistItem(
                        question="Reachable?",
                        file_path="app/a.py",
                        line=1,
                        expected_if_vulnerable="YES",
                    )
                ],
                verification_status="PASSED",
            )
        )
    return AuditReport(
        schema_version="1.2",
        audit_mode="agent",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        target_repo_name="repo",
        repo_fingerprint="rfp",
        config_fingerprint="cfp",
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
            log_excerpt="",
            warnings=[],
        ),
        findings=findings,
        slices_summary=[],
        verdicts=verdicts,
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=1,
            llm_calls_limit=10,
            tokens_by_tier={"fast": 100, "strong": 200},
            usage_status="actual",
            cache_hits=0,
            cache_misses=1,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )


def _sample_eval(run_id: str = "1122334455667788") -> EvalReport:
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
    return EvalReport(
        schema_version="1.1",
        run_id=run_id,
        created_at=datetime(2026, 12, 28, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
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
        warnings=[],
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


def test_feedback_entry_default_and_custom_root_interactive_script_equivalence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Default root is ./eval_runs
    monkeypatch.chdir(tmp_path)
    default_root = tmp_path / "eval_runs"
    eval_paths = write_eval_reports(_sample_eval("1122334455667788"), default_root)
    res_def = CLI.invoke(
        app,
        [
            "feedback",
            "1122334455667788",
            "--helpful",
            "yes",
            "--decision",
            "acted",
        ],
    )
    assert res_def.exit_code == 0
    assert (eval_paths.run_dir / "feedback.json").is_file()
    assert parse_feedback_json(
        (eval_paths.run_dir / "feedback.json").read_text()
    ) == parse_feedback_json(
        {
            "schema_version": "1.0",
            "run_id": "1122334455667788",
            "helpful": True,
            "decision": "acted",
            "review_seconds": None,
            "external_feedback": None,
            "reason": None,
        }
    )

    # 2. Custom root: interactive vs script equivalence
    root_a = tmp_path / "reports_a"
    root_b = tmp_path / "reports_b"
    paths_a = write_reports(_sample_audit("0123456789abcdef"), root_a)
    paths_b = write_reports(_sample_audit("0123456789abcdef"), root_b)

    stdin = io.StringIO("yes\nno\nduplicate\n75\n")
    stdout = io.StringIO()
    code_i, lines_i, rec_i = execute_feedback(
        "0123456789abcdef",
        root=root_a,
        is_tty=True,
        stdin=stdin,
        stdout=stdout,
    )
    assert code_i == 0 and rec_i is not None
    assert "Saved" in "\n".join(lines_i)

    res_s = CLI.invoke(
        app,
        [
            "feedback",
            "0123456789abcdef",
            "--root",
            str(root_b),
            "--helpful",
            "yes",
            "--decision",
            "no_action",
            "--reason",
            "duplicate",
            "--review-seconds",
            "75",
        ],
    )
    assert res_s.exit_code == 0
    assert (paths_a.run_dir / "feedback.json").read_bytes() == (
        paths_b.run_dir / "feedback.json"
    ).read_bytes()
    assert json.loads((paths_a.run_dir / "feedback.json").read_text(encoding="utf-8")) == {
        "schema_version": "1.0",
        "run_id": "0123456789abcdef",
        "helpful": True,
        "decision": "no_action",
        "review_seconds": 75,
        "external_feedback": None,
        "reason": "duplicate",
    }

    # 3. Conditional follow-up: acted/pending do not ask reason; review_seconds can be skipped;
    #    even with multiple findings, interactive asks once per top-level report
    root_c = tmp_path / "reports_c"
    paths_c = write_reports(_sample_audit("abcdef0123456789", findings_count=5), root_c)
    out_c = io.StringIO()
    code_c, _, rec_c = execute_feedback(
        "abcdef0123456789",
        root=root_c,
        is_tty=True,
        stdin=io.StringIO("unknown\npending\n\n"),
        stdout=out_c,
    )
    assert code_c == 0 and rec_c is not None
    assert "Reason for no_action" not in out_c.getvalue()
    assert out_c.getvalue().count("Was this report helpful?") == 1
    assert rec_c.helpful is None and rec_c.decision == "pending" and rec_c.review_seconds is None
    assert (paths_c.run_dir / "feedback.json").is_file()


def test_feedback_entry_pre_validates_before_prompting_and_rejects_bad_targets(
    tmp_path: Path,
) -> None:
    root = tmp_path / "reports"
    root.mkdir()
    prompt_called = False

    class _ExplodingStdin(io.StringIO):
        def readline(self, *_a, **_k):
            nonlocal prompt_called
            prompt_called = True
            return "yes\n"

    # Bad run_id, missing dir, conflicting reports, invalid version, oversized report -> exit 2
    bad_runs = ["not-hex", "0123456789abcdef"]
    for rid in bad_runs:
        code, lines, _ = execute_feedback(
            rid,
            root=root,
            is_tty=True,
            stdin=_ExplodingStdin(),
            stdout=io.StringIO(),
        )
        assert code == 2
        assert not prompt_called
        assert rid not in "\n".join(lines) and str(root) not in "\n".join(lines)

    # Conflicting reports in same dir
    conflict_dir = root / "1111222233334444"
    conflict_dir.mkdir()
    (conflict_dir / "audit_report.json").write_text(
        _sample_audit("1111222233334444").model_dump_json(), encoding="utf-8"
    )
    (conflict_dir / "eval_report.json").write_text(
        _sample_eval("1111222233334444").model_dump_json(), encoding="utf-8"
    )
    code_cf, lines_cf, _ = execute_feedback(
        "1111222233334444", root=root, is_tty=True, stdin=_ExplodingStdin(), stdout=io.StringIO()
    )
    assert code_cf == 2 and not prompt_called
    assert "1111222233334444" not in "\n".join(lines_cf)

    # Non-interactive without answers -> immediate exit 2 without reading stdin or writing
    write_reports(_sample_audit("2222333344445555"), root)
    res_nontty = CLI.invoke(app, ["feedback", "2222333344445555", "--root", str(root)])
    assert res_nontty.exit_code == 2
    assert not (root / "2222333344445555" / "feedback.json").exists()

    # Script mode missing required fields or invalid option -> exit 2 without echoing input
    res_missing = CLI.invoke(
        app,
        ["feedback", "2222333344445555", "--root", str(root), "--helpful", "yes"],
    )
    assert res_missing.exit_code == 2
    res_bad_val = CLI.invoke(
        app,
        [
            "feedback",
            "2222333344445555",
            "--root",
            str(root),
            "--helpful",
            "secret-invalid-token",
            "--decision",
            "acted",
        ],
    )
    assert res_bad_val.exit_code == 2
    assert "secret-invalid-token" not in res_bad_val.output
    assert not (root / "2222333344445555" / "feedback.json").exists()


def test_feedback_entry_interactive_shortcuts_are_not_script_values(tmp_path: Path) -> None:
    rid = "0000000000000042"
    paths = write_eval_reports(_sample_eval(rid), tmp_path)
    command = ["feedback", rid, "--root", str(tmp_path)]
    for answers in (
        ["--helpful", "1", "--decision", "acted"],
        ["--helpful", "yes", "--decision", "yes"],
        ["--helpful", "no", "--decision", "no_action", "--reason", "1"],
        ["--helpful", "unknown", "--decision", "pending", "--external-feedback", "2"],
    ):
        assert CLI.invoke(app, command + answers).exit_code == 2
        assert not (paths.run_dir / "feedback.json").exists()

    code, _, record = execute_feedback(
        rid,
        root=tmp_path,
        is_tty=True,
        stdin=io.StringIO("有帮助\n否\n重复\n75\n"),
        stdout=io.StringIO(),
    )
    assert code == 0 and record is not None
    assert record.helpful and record.reason == "duplicate" and record.review_seconds == 75


def test_feedback_entry_bad_report_does_not_interrupt_stats(tmp_path: Path) -> None:
    rid = "0000000000000042"
    bad = write_eval_reports(_sample_eval(rid), tmp_path)
    write_eval_reports(_sample_eval("0000000000000043"), tmp_path)
    # The JSON decoder can raise a plain ValueError on an oversized integer.
    bad.json_path.write_bytes(b'{"bad_number":' + b"8" * 5000 + b"}")
    stats = CLI.invoke(app, ["stats", str(tmp_path)])
    assert stats.exit_code == 2
    assert "invalid_reports=1" in stats.stdout and "Valid runs: 1" in stats.stdout
    result = CLI.invoke(app, ["feedback", rid, "--root", str(tmp_path)])
    assert result.exit_code == 2 and "INVALID_TARGET" in result.output
    assert not (bad.run_dir / "feedback.json").exists()


def test_feedback_entry_unresolvable_root_is_a_clean_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable_home(path: Path) -> Path:
        raise RuntimeError("private-home")

    monkeypatch.setattr(Path, "expanduser", unavailable_home)
    for command, error in (
        (["stats", "reports"], "STATS_INCOMPLETE"),
        (["feedback", "0000000000000042", "--root", "reports"], "INVALID_TARGET"),
    ):
        result = CLI.invoke(app, command)
        assert result.exit_code == 2 and error in result.output
        assert "private-home" not in result.output


def test_feedback_entry_never_prompts_during_report_generation_or_rendering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_stdin(*_a, **_k):
        raise AssertionError("Report generation/rendering must never read stdin")

    monkeypatch.setattr(sys.stdin, "readline", fail_stdin)

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("x = 1\n", encoding="utf-8")
    sim = tmp_path / "sim.py"
    sim.write_text(
        "import json, pathlib, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        "(out / 'report.sarif').write_text(\n"
        "    json.dumps({'version': '2.1.0', 'runs': [{'results': []}]})\n"
        ")\n"
        "(out / 'scan_summary.json').write_text(\n"
        "    json.dumps({'filesScanned': 1, 'findingsCount': 0})\n"
        ")\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    code, _, rep = execute_audit(
        repo,
        output_dir=out,
        base_dir=REPO_ROOT,
        offline=True,
        skip_binary_check=True,
        command_builder=lambda _s, _r, o: [sys.executable, str(sim), str(o)],
    )
    assert code == 0 and rep is not None
    assert not (out / rep.run_id / "feedback.json").exists()
    render_markdown(rep)
    render_html(rep)


def test_feedback_save_concurrent_first_submissions_preserve_first_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "reports"
    paths = write_reports(_sample_audit("0123456789abcdef"), root)
    fb_path = paths.run_dir / "feedback.json"

    # 1. Interactive passes pre-check; before finishing prompts, a concurrent script submits first
    class _ConcurrentStdin(io.StringIO):
        def __init__(self) -> None:
            super().__init__("yes\nacted\n30\n")
            self._raced = False

        def readline(self, *args, **kwargs) -> str:
            line = super().readline(*args, **kwargs)
            if not self._raced:
                self._raced = True
                r_code, _, _ = execute_feedback(
                    "0123456789abcdef",
                    root=root,
                    helpful="no",
                    decision="no_action",
                    reason="not_applicable",
                    review_seconds=12,
                )
                assert r_code == 0
            return line

    code_late, lines_late, rec_late = execute_feedback(
        "0123456789abcdef",
        root=root,
        is_tty=True,
        stdin=_ConcurrentStdin(),
        stdout=io.StringIO(),
    )
    assert code_late == 2 and rec_late is None
    assert "FEEDBACK_EXISTS" in "\n".join(lines_late)
    assert "Saved" not in "\n".join(lines_late)
    first_bytes = fb_path.read_bytes()
    assert parse_feedback_json(first_bytes).helpful is False
    assert [p.name for p in paths.run_dir.iterdir() if p.name.startswith(".feedback.tmp")] == []

    # 2. Script vs script: second script passes pre-check, first script commits right before os.link
    fb_path.unlink()
    real_link = os.link
    raced_script = False

    def racing_link(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        nonlocal raced_script
        if not raced_script and dst == "feedback.json":
            raced_script = True
            c_code, _, _ = execute_feedback(
                "0123456789abcdef",
                root=root,
                helpful="yes",
                decision="pending",
            )
            assert c_code == 0
        return real_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "link", racing_link)
    code_s2, lines_s2, rec_s2 = execute_feedback(
        "0123456789abcdef",
        root=root,
        helpful="no",
        decision="acted",
    )
    assert code_s2 == 2 and rec_s2 is None
    assert "FEEDBACK_EXISTS" in "\n".join(lines_s2)
    assert parse_feedback_json(fb_path.read_bytes()).helpful is True
    assert [p.name for p in paths.run_dir.iterdir() if p.name.startswith(".feedback.tmp")] == []


def test_feedback_save_update_preserves_fields_clears_reason_and_guards_overwrite(
    tmp_path: Path,
) -> None:
    root = tmp_path / "reports"
    paths = write_reports(_sample_audit("0123456789abcdef"), root)
    fb_path = paths.run_dir / "feedback.json"

    # --update when feedback is missing -> exit 2
    res_no_fb = CLI.invoke(
        app,
        ["feedback", "0123456789abcdef", "--root", str(root), "--update", "--decision", "acted"],
    )
    assert res_no_fb.exit_code == 2 and not fb_path.exists()

    # Initial creation
    res_init = CLI.invoke(
        app,
        [
            "feedback",
            "0123456789abcdef",
            "--root",
            str(root),
            "--helpful",
            "yes",
            "--decision",
            "no_action",
            "--reason",
            "duplicate",
            "--review-seconds",
            "75",
        ],
    )
    assert res_init.exit_code == 0
    initial_bytes = fb_path.read_bytes()

    # Re-running without --update does NOT overwrite
    res_no_flag = CLI.invoke(
        app,
        [
            "feedback",
            "0123456789abcdef",
            "--root",
            str(root),
            "--helpful",
            "no",
            "--decision",
            "acted",
        ],
    )
    assert res_no_flag.exit_code == 2
    assert fb_path.read_bytes() == initial_bytes

    # --update without any answer flags -> exit 2
    res_empty_upd = CLI.invoke(
        app,
        ["feedback", "0123456789abcdef", "--root", str(root), "--update"],
    )
    assert res_empty_upd.exit_code == 2
    assert fb_path.read_bytes() == initial_bytes

    # --update keeping no_action & updating only external_feedback preserves reason/helpful/seconds
    res_keep_reason = CLI.invoke(
        app,
        [
            "feedback",
            "0123456789abcdef",
            "--root",
            str(root),
            "--update",
            "--external-feedback",
            "no",
        ],
    )
    assert res_keep_reason.exit_code == 0
    mid = parse_feedback_json(fb_path.read_text(encoding="utf-8"))
    assert (
        mid.decision == "no_action" and mid.reason == "duplicate" and mid.external_feedback is False
    )

    # --update changing to acted clears obsolete reason while keeping helpful and review_seconds
    res_upd = CLI.invoke(
        app,
        [
            "feedback",
            "0123456789abcdef",
            "--root",
            str(root),
            "--update",
            "--decision",
            "acted",
            "--external-feedback",
            "yes",
        ],
    )
    assert res_upd.exit_code == 0
    updated = parse_feedback_json(fb_path.read_text(encoding="utf-8"))
    assert updated == parse_feedback_json(
        {
            "schema_version": "1.0",
            "run_id": "0123456789abcdef",
            "helpful": True,
            "decision": "acted",
            "review_seconds": 75,
            "external_feedback": True,
            "reason": None,
        }
    )
    stats = summarize_outcomes(root)
    assert stats.valid_runs == 1 and stats.valid_feedback_runs == 1


def test_feedback_save_interactive_confirm_cancel_abort_and_write_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "reports"
    paths = write_reports(_sample_audit("0123456789abcdef"), root)
    fb_path = paths.run_dir / "feedback.json"

    # 1. EOF mid-create leaves no file and no temp files
    code_eof, lines_eof, _ = execute_feedback(
        "0123456789abcdef",
        root=root,
        is_tty=True,
        stdin=io.StringIO("yes\n"),
        stdout=io.StringIO(),
    )
    assert code_eof == 2 and not fb_path.exists()
    assert "Saved" not in "\n".join(lines_eof)

    # 2. KeyboardInterrupt mid-create leaves no file
    class _InterruptStdin(io.StringIO):
        def readline(self, *args, **kwargs) -> str:
            raise KeyboardInterrupt

    code_int, lines_int, _ = execute_feedback(
        "0123456789abcdef",
        root=root,
        is_tty=True,
        stdin=_InterruptStdin(),
        stdout=io.StringIO(),
    )
    assert code_int == 2 and not fb_path.exists()
    assert "Saved" not in "\n".join(lines_int)

    # 3. Write failure on create -> exit 5, no file, no temp files
    real_link = os.link

    def fail_link(*_a, **_k):
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(os, "link", fail_link)
    code_werr, lines_werr, _ = execute_feedback(
        "0123456789abcdef",
        root=root,
        helpful="yes",
        decision="acted",
    )
    assert code_werr == 5 and not fb_path.exists()
    assert "Saved" not in "\n".join(lines_werr)
    assert [p.name for p in paths.run_dir.iterdir() if p.name.startswith(".feedback.tmp")] == []
    monkeypatch.setattr(os, "link", real_link)

    # Create valid initial feedback
    assert (
        execute_feedback(
            "0123456789abcdef",
            root=root,
            helpful="yes",
            decision="no_action",
            reason="unclear",
            review_seconds=45,
        )[0]
        == 0
    )
    orig_bytes = fb_path.read_bytes()

    # 4. Interactive update declined at confirmation -> original bytes preserved, no Saved message
    out_decl = io.StringIO()
    code_decl, lines_decl, rec_decl = execute_feedback(
        "0123456789abcdef",
        root=root,
        is_tty=True,
        stdin=io.StringIO("\nacted\n\nyes\nn\n"),
        stdout=out_decl,
    )
    assert rec_decl is None and code_decl == 0
    assert "Existing feedback:" in out_decl.getvalue()
    assert "Saved" not in "\n".join(lines_decl)
    assert fb_path.read_bytes() == orig_bytes

    # 5. Interactive update confirmed -> preserves unchanged fields, clears reason, sets external
    code_ok, lines_ok, rec_ok = execute_feedback(
        "0123456789abcdef",
        root=root,
        is_tty=True,
        stdin=io.StringIO("\nacted\n\nyes\ny\n"),
        stdout=io.StringIO(),
    )
    assert code_ok == 0 and rec_ok is not None
    assert "Saved" in "\n".join(lines_ok)
    assert rec_ok.helpful is True and rec_ok.review_seconds == 45
    assert rec_ok.decision == "acted" and rec_ok.reason is None and rec_ok.external_feedback is True

    # 6. Write failure on update -> exit 5, previous file bytes unchanged, zero temp files
    updated_bytes = fb_path.read_bytes()
    monkeypatch.setattr(os, "replace", lambda *_a, **_k: (_ for _ in ()).throw(OSError(5, "EIO")))
    code_upd_err, lines_upd_err, _ = execute_feedback(
        "0123456789abcdef",
        root=root,
        update=True,
        external_feedback="no",
    )
    assert code_upd_err == 5
    assert "Saved" not in "\n".join(lines_upd_err)
    assert fb_path.read_bytes() == updated_bytes
    assert [p.name for p in paths.run_dir.iterdir() if p.name.startswith(".feedback.tmp")] == []


def test_feedback_limits_16mib_report_and_16kib_feedback(tmp_path: Path) -> None:
    root = tmp_path / "reports"
    r_ok = write_reports(_sample_audit("0000000000000031"), root)
    r_over = write_reports(_sample_audit("0000000000000032"), root)
    r_ok.json_path.write_bytes(r_ok.json_path.read_bytes().ljust(REPORT_MAX_BYTES, b" "))
    r_over.json_path.write_bytes(r_over.json_path.read_bytes().ljust(REPORT_MAX_BYTES + 1, b" "))

    # Report exactly 16 MiB allows feedback; +1 byte rejects before prompting and writes nothing
    code_ok, _, rec_ok = execute_feedback(
        "0000000000000031",
        root=root,
        helpful="yes",
        decision="acted",
    )
    assert code_ok == 0 and rec_ok is not None

    prompt_called = False

    class _TrapStdin(io.StringIO):
        def readline(self, *args, **kwargs) -> str:
            nonlocal prompt_called
            prompt_called = True
            return "yes\n"

    code_over, _, rec_over = execute_feedback(
        "0000000000000032",
        root=root,
        is_tty=True,
        stdin=_TrapStdin(),
        stdout=io.StringIO(),
    )
    assert code_over == 2 and rec_over is None and not prompt_called
    assert not (r_over.run_dir / "feedback.json").exists()

    # Existing feedback exactly 16 KiB allowed for --update; +1 byte rejected with exit 2
    fb_ok_path = r_ok.run_dir / "feedback.json"
    fb_ok_path.write_bytes(fb_ok_path.read_bytes().ljust(FEEDBACK_MAX_BYTES, b" "))
    code_u_ok, _, _ = execute_feedback(
        "0000000000000031",
        root=root,
        update=True,
        external_feedback="yes",
    )
    assert code_u_ok == 0
    fb_ok_path.write_bytes(fb_ok_path.read_bytes().ljust(FEEDBACK_MAX_BYTES + 1, b" "))
    code_u_over, _, _ = execute_feedback(
        "0000000000000031",
        root=root,
        update=True,
        external_feedback="no",
    )
    assert code_u_over == 2

    # Unreadable feedback/report and special FIFO feedback -> exit 2
    fifo_run = write_reports(_sample_audit("0000000000000033"), root)
    os.mkfifo(fifo_run.run_dir / "feedback.json")
    assert (
        execute_feedback(
            "0000000000000033",
            root=root,
            helpful="yes",
            decision="acted",
        )[0]
        == 2
    )

    stats = summarize_outcomes(root)
    assert stats.valid_runs == 2  # 0031 and 0033 (0032 excluded as oversized)
    assert stats.anomalies["oversized_reports"] == 1
    assert stats.anomalies["invalid_feedback"] == 2  # 0031 (>16KiB) + 0033 (FIFO)
