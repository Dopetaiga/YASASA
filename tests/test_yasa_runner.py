"""Tests for YasaPythonRunner subprocess isolation, cwd separation, and timeout cleanup."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from yasa_agent.artifacts import DEFAULT_RULE_RELATIVE_PATH
from yasa_agent.config import Settings
from yasa_agent.runner.executor import YasaPythonRunner
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_target(tmp_path: Path) -> Path:
    target = tmp_path / "target_repo"
    (target / "app").mkdir(parents=True)
    (target / "app" / "routes.py").write_text(
        "def run_ping(host: str):\n    return host\n", encoding="utf-8"
    )
    (target / "app" / "helper.py").write_text(
        "import os\ndef execute_host(cmd: str):\n    os.system(cmd)\n", encoding="utf-8"
    )
    return target


def test_missing_binaries_fail_fast_config_error(tmp_path: Path) -> None:
    target = _make_target(tmp_path)
    settings = Settings(
        yasa_path=tmp_path / "no_yasa",
        uast4py_path=tmp_path / "no_uast4py",
    )
    runner = YasaPythonRunner(settings)
    result = runner.run_scan(
        target,
        rule_paths=[DEFAULT_RULE_RELATIVE_PATH],
        base_dir=REPO_ROOT,
    )
    assert result.diagnostics.run_status == "CONFIG_ERROR"
    assert any("yasa" in w for w in result.diagnostics.warnings)
    assert any("uast4py" in w for w in result.diagnostics.warnings)


def test_successful_simulated_run_isolates_cwd_and_injects_mem_env(
    tmp_path: Path, monkeypatch: object
) -> None:
    target = _make_target(tmp_path)
    caller_cwd = tmp_path / "caller_cwd"
    caller_cwd.mkdir()
    before_target = compute_directory_fingerprint(target)

    # Simulated engine writes logs/ into its cwd, checks env var, and outputs valid empty report
    sim_script = tmp_path / "sim_engine.py"
    sim_script.write_text(
        """
import json, os, pathlib, sys
cwd = pathlib.Path.cwd()
(cwd / "logs").mkdir(exist_ok=True)
(cwd / "logs" / "engine.log").write_text("cwd log ok\\n", encoding="utf-8")
report_dir = pathlib.Path(sys.argv[1])
assert os.environ.get("YASA_EP_MEM_LIMIT_DELTA_MB") == "512"
empty_sarif = {"version": "2.1.0", "runs": [{"results": []}]}
(report_dir / "report.sarif").write_text(json.dumps(empty_sarif))
(report_dir / "scan_summary.json").write_text(json.dumps({"filesScanned": 2, "findingsCount": 0}))
print("Authorization: Bearer super-secret-token-12345")
print("scan completed")
""",
        encoding="utf-8",
    )

    settings = Settings(yasa_mem_limit_delta_mb=512, yasa_timeout_seconds=10)
    runner = YasaPythonRunner(settings)
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    result = runner.run_scan(
        target,
        rule_paths=[DEFAULT_RULE_RELATIVE_PATH],
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
        command_builder=lambda _staging, _rules, report_dir: [
            sys.executable,
            str(sim_script),
            str(report_dir),
        ],
    )

    assert result.diagnostics.run_status == "COMPLETED"
    assert result.diagnostics.yasa_exit_code == 0
    assert result.diagnostics.yasa_version == "0.2.30-sim"
    assert result.diagnostics.files_scanned == 2
    assert result.findings == []
    assert "super-secret-token-12345" not in result.diagnostics.log_excerpt
    assert "[REDACTED]" in result.diagnostics.log_excerpt
    # Neither caller_cwd nor target repo received any logs/ pollution
    assert not (caller_cwd / "logs").exists()
    assert not (target / "logs").exists()
    assert compute_directory_fingerprint(target) == before_target


def test_nonzero_exit_marks_engine_error_and_preserves_target(tmp_path: Path) -> None:
    target = _make_target(tmp_path)
    before_target = compute_directory_fingerprint(target)

    fail_script = tmp_path / "fail_engine.py"
    fail_script.write_text(
        "import sys; print('fatal crash', file=sys.stderr); sys.exit(42)\n",
        encoding="utf-8",
    )

    runner = YasaPythonRunner(Settings(yasa_timeout_seconds=10))
    result = runner.run_scan(
        target,
        rule_paths=[DEFAULT_RULE_RELATIVE_PATH],
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, _o: [sys.executable, str(fail_script)],
    )
    assert result.diagnostics.run_status == "ENGINE_ERROR"
    assert result.diagnostics.yasa_exit_code == 42
    assert "fatal crash" in result.diagnostics.log_excerpt
    assert compute_directory_fingerprint(target) == before_target


def test_timeout_escalates_sigterm_to_sigkill_and_reaps_process_group(tmp_path: Path) -> None:
    target = _make_target(tmp_path)
    before_target = compute_directory_fingerprint(target)

    # Child ignores SIGTERM and emits bounded large output to test non-blocking drain + SIGKILL
    stubborn_script = tmp_path / "stubborn_engine.py"
    stubborn_script.write_text(
        """
import signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
sys.stdout.write("A" * 50000 + "\\n")
sys.stdout.flush()
time.sleep(30)
""",
        encoding="utf-8",
    )

    runner = YasaPythonRunner(
        Settings(yasa_timeout_seconds=1),
        term_grace_seconds=0.2,
        max_log_bytes=2048,
    )
    result = runner.run_scan(
        target,
        rule_paths=[DEFAULT_RULE_RELATIVE_PATH],
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, _o: [sys.executable, str(stubborn_script)],
    )
    assert result.diagnostics.run_status == "TIMED_OUT"
    assert result.diagnostics.timed_out is True
    assert len(result.diagnostics.log_excerpt.encode("utf-8")) <= 2048
    assert compute_directory_fingerprint(target) == before_target


def test_subprocess_uses_minimal_env_whitelist_isolating_host_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    target = _make_target(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-host-leak-test-999999")
    monkeypatch.setenv(
        "YASA_AGENT_FAST",
        '[{"base_url":"http://127.0.0.1:3425/v1","model":"m","api_key":"sk-yasa-leak-888888"}]',
    )

    env_dump_file = tmp_path / "child_env.json"
    probe_script = tmp_path / "fake_yasa_env.py"
    probe_script.write_text(
        f"""#!/usr/bin/env python3
import json, os, pathlib, sys
pathlib.Path({str(env_dump_file)!r}).write_text(json.dumps(dict(os.environ)), encoding="utf-8")
if "--version" in sys.argv:
    print("0.2.30-env-test")
    sys.exit(0)
out_dir = pathlib.Path(sys.argv[sys.argv.index("--report") + 1])
(out_dir / "scan_summary.json").write_text(json.dumps({{"fileCount": 1, "findingCount": 0}}))
""",
        encoding="utf-8",
    )
    probe_script.chmod(0o755)
    fake_uast = tmp_path / "fake_uast"
    fake_uast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_uast.chmod(0o755)

    runner = YasaPythonRunner(
        Settings(yasa_path=probe_script, uast4py_path=fake_uast, yasa_timeout_seconds=10)
    )
    ver, errs = runner.probe_version()
    assert errs == []
    assert ver == "0.2.30-env-test"
    probe_env = json.loads(env_dump_file.read_text(encoding="utf-8"))
    assert "OPENAI_API_KEY" not in probe_env
    assert "YASA_AGENT_FAST" not in probe_env

    res = runner.run_scan(
        target,
        rule_paths=[DEFAULT_RULE_RELATIVE_PATH],
        base_dir=REPO_ROOT,
        yasa_version_override="0.2.30-env-test",
    )
    assert res.diagnostics.run_status == "COMPLETED"
    scan_env = json.loads(env_dump_file.read_text(encoding="utf-8"))
    assert "OPENAI_API_KEY" not in scan_env
    assert "YASA_AGENT_FAST" not in scan_env
    assert scan_env["YASA_EP_MEM_LIMIT_DELTA_MB"] == "512"


def test_probe_version_uses_isolated_temp_cwd(tmp_path: Path, monkeypatch: object) -> None:
    fake_yasa = tmp_path / "fake_yasa"
    fake_yasa.write_text(
        "#!/bin/sh\nmkdir -p logs && touch logs/probe.log\necho 'yasa 0.2.30-inner-dev'\n",
        encoding="utf-8",
    )
    fake_yasa.chmod(0o755)
    fake_uast = tmp_path / "fake_uast4py"
    fake_uast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_uast.chmod(0o755)

    caller_cwd = tmp_path / "clean_cwd"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    runner = YasaPythonRunner(Settings(yasa_path=fake_yasa, uast4py_path=fake_uast))
    version, errors = runner.probe_version()
    assert errors == []
    assert version == "0.2.30-inner-dev"
    assert not (caller_cwd / "logs").exists()


def test_javascript_profile_zero_uast4py_and_default_checker_id(tmp_path: Path) -> None:
    import json

    from yasa_agent.artifacts import default_rule_path_for_language
    from yasa_agent.languages import JAVASCRIPT_PROFILE

    target = tmp_path / "ts_target"
    (target / "src").mkdir(parents=True)
    (target / "node_modules" / "pkg").mkdir(parents=True)
    (target / "src" / "route.ts").write_text("export const x = 1;\n", encoding="utf-8")
    (target / "src" / "secrets.ts").write_text("export const k = 'bad';\n", encoding="utf-8")
    (target / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n")

    argv_dump = tmp_path / "argv.json"
    fake_yasa = tmp_path / "fake_yasa_js.py"
    fake_yasa.write_text(
        f"""#!/usr/bin/env python3
import json, pathlib, sys
if "--version" in sys.argv:
    print("0.2.30-js-test")
    sys.exit(0)
pathlib.Path({str(argv_dump)!r}).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
out_dir = pathlib.Path(sys.argv[sys.argv.index("--report") + 1])
loc = {{"artifactLocation": {{"uri": "file:///src/route.ts"}}, "region": {{"startLine": 1}}}}
snip_reg = {{"startLine": 1, "snippet": {{"text": "export const x = 1;"}}}}
hop_loc = {{"physicalLocation": {{**loc, "region": snip_reg}}}}
sarif = {{
    "version": "2.1.0",
    "runs": [{{
        "results": [{{
            "entrypoint": {{"filePath": "/src/route.ts", "attribute": "fullCallGraphMade"}},
            "sinkInfo": {{"sinkRule": "exec", "sinkAttribute": ["CWE-78:CommandInjection"]}},
            "locations": [{{"physicalLocation": loc}}],
            "codeFlows": [{{"threadFlows": [{{"locations": [{{"location": hop_loc}}]}}]}}]
        }}]
    }}]
}}
(out_dir / "report.sarif").write_text(json.dumps(sarif), encoding="utf-8")
(out_dir / "scan_summary.json").write_text(json.dumps({{"filesScanned": 1, "findingsCount": 1}}))
""",
        encoding="utf-8",
    )
    fake_yasa.chmod(0o755)

    runner = YasaPythonRunner(
        Settings(
            yasa_path=fake_yasa,
            uast4py_path=tmp_path / "missing_uast4py",
            yasa_timeout_seconds=10,
        )
    )
    assert runner.check_binaries(profile=JAVASCRIPT_PROFILE) == []
    res = runner.run_scan(
        target,
        rule_paths=[default_rule_path_for_language("javascript")],
        base_dir=REPO_ROOT,
        profile=JAVASCRIPT_PROFILE,
    )
    assert res.diagnostics.run_status == "COMPLETED"
    argv = json.loads(argv_dump.read_text(encoding="utf-8"))
    assert "--language" in argv and argv[argv.index("--language") + 1] == "javascript"
    assert "--checkerIds" in argv and argv[argv.index("--checkerIds") + 1] == "taint_flow_js_input"
    assert "--uastSDKPath" not in argv
    assert len(res.findings) == 1
    assert res.findings[0].checker_id == "taint_flow_js_input"
    assert res.findings[0].sink_rule == "exec"
