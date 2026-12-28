"""Tests for yasa-agent CLI (doctor, audit, exit codes 0/1/2/3/4/5, cwd isolation, redaction)."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import yaml
from typer.testing import CliRunner

from yasa_agent.cli import app, execute_audit, execute_doctor
from yasa_agent.models import AuditReport

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = CliRunner()


def _make_fake_binaries(tmp_path: Path) -> tuple[Path, Path]:
    fake_yasa = tmp_path / "fake_yasa"
    fake_yasa.write_text(
        "#!/bin/sh\nmkdir -p logs && echo ok > logs/probe.log\necho 'yasa 0.2.30-inner-dev'\n",
        encoding="utf-8",
    )
    fake_yasa.chmod(0o755)
    fake_uast = tmp_path / "fake_uast4py"
    fake_uast.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_uast.chmod(0o755)
    return fake_yasa, fake_uast


def _seed_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "sample_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text(
        "import os\ndef run(cmd: str):\n    return os.system(cmd)\n",
        encoding="utf-8",
    )
    return repo


def test_doctor_offline_default_keyless_endpoint_and_zero_logs_pollution(
    tmp_path: Path, monkeypatch: object
) -> None:
    fake_yasa, fake_uast = _make_fake_binaries(tmp_path)
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(fake_yasa),
                "uast4py_path": str(fake_uast),
                "fast": [{"base_url": "http://127.0.0.1:3425/v1", "model": "local-fast"}],
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "local-strong"}],
                "cache_path": str(tmp_path / "cache" / "gw.db"),
            }
        ),
        encoding="utf-8",
    )
    caller_cwd = tmp_path / "caller"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    code, lines = execute_doctor(config_path=cfg, base_dir=REPO_ROOT)
    assert code == 0
    assert any("0.2.30-inner-dev" in line for line in lines)
    assert any("offline-default" in line for line in lines)
    assert not (caller_cwd / "logs").exists()


def test_doctor_offline_and_check_api_conflict_exits_2(tmp_path: Path) -> None:
    res = CLI.invoke(app, ["doctor", "--offline", "--check-api"])
    assert res.exit_code == 2
    assert "cannot be used together" in res.output


def test_doctor_check_api_with_mock_http_and_redaction(tmp_path: Path) -> None:
    fake_yasa, fake_uast = _make_fake_binaries(tmp_path)
    secret = "sk-doctor-top-secret-999"
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(fake_yasa),
                "uast4py_path": str(fake_uast),
                "strong": [
                    {
                        "base_url": "http://127.0.0.1:3425/v1",
                        "model": "gpt-test",
                        "api_key": secret,
                    }
                ],
                "cache_path": str(tmp_path / "cache" / "gw.db"),
            }
        ),
        encoding="utf-8",
    )

    def ok_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
            },
        )

    code, lines = execute_doctor(
        config_path=cfg,
        base_dir=REPO_ROOT,
        check_api=True,
        transport=httpx.MockTransport(ok_handler),
    )
    assert code == 0
    joined = "\n".join(lines)
    assert secret not in joined
    assert "OK   [api:strong]" in joined


def test_doctor_missing_binaries_exits_2(tmp_path: Path) -> None:
    cfg = tmp_path / "missing.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(tmp_path / "no_yasa"),
                "uast4py_path": str(tmp_path / "no_uast4py"),
            }
        ),
        encoding="utf-8",
    )
    res = CLI.invoke(app, ["doctor", "--config", str(cfg)])
    assert res.exit_code == 2
    assert "FAIL [engine]" in res.output


def test_audit_exit_codes_0_2_3_4_5_and_terminal_redaction(tmp_path: Path) -> None:
    repo = _seed_repo(tmp_path)
    secret = "sk-audit-secret-value-8888"

    def _make_cfg(max_calls: int = 10) -> Path:
        p = tmp_path / f"cfg_{max_calls}.yaml"
        p.write_text(
            yaml.safe_dump(
                {
                    "strong": [
                        {
                            "base_url": "http://127.0.0.1:3425/v1",
                            "model": "gpt-strong",
                            "api_key": secret,
                        }
                    ],
                    "max_llm_calls": max_calls,
                    "cache_path": str(tmp_path / "cache" / f"gw_{max_calls}.db"),
                }
            ),
            encoding="utf-8",
        )
        return p

    # Exit 0: COMPLETED (zero findings)
    ok_script = tmp_path / "sim_ok.py"
    ok_script.write_text(
        "import json, pathlib, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        "sarif = {'version': '2.1.0', 'runs': [{'results': []}]}\n"
        "(out / 'report.sarif').write_text(json.dumps(sarif))\n"
        "summary = {'filesScanned': 1, 'findingsCount': 0}\n"
        "(out / 'scan_summary.json').write_text(json.dumps(summary))\n",
        encoding="utf-8",
    )
    out0 = tmp_path / "out_0"
    code, lines, report = execute_audit(
        repo,
        output_dir=out0,
        config_path=_make_cfg(),
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(ok_script), str(out)],
    )
    assert code == 0
    assert report is not None
    run_dir0 = out0 / report.run_id
    assert (run_dir0 / "audit_report.json").is_file()
    assert (run_dir0 / "audit_report.md").is_file()
    assert (run_dir0 / "audit_report.html").is_file()
    assert secret not in "\n".join(lines)
    assert secret not in (run_dir0 / "audit_report.json").read_text(encoding="utf-8")
    AuditReport.model_validate_json((run_dir0 / "audit_report.json").read_text(encoding="utf-8"))

    # Exit 2: CONFIG_ERROR (output_dir inside target repo -> ZERO files written inside repo!)
    from yasa_agent.runner import compute_directory_fingerprint

    before_repo_fp = compute_directory_fingerprint(repo)
    inside_out = repo / "inside_report"
    code2, _lines2, _ = execute_audit(
        repo,
        output_dir=inside_out,
        config_path=_make_cfg(),
        base_dir=REPO_ROOT,
        skip_binary_check=True,
    )
    assert code2 == 2
    assert not inside_out.exists()
    assert compute_directory_fingerprint(repo) == before_repo_fp

    # Exit 3: ENGINE_ERROR / INVALID_OUTPUT
    bad_script = tmp_path / "sim_bad.py"
    bad_script.write_text("import sys; sys.exit(9)\n", encoding="utf-8")
    code3, _lines3, _ = execute_audit(
        repo,
        output_dir=tmp_path / "out_3",
        config_path=_make_cfg(),
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, _o: [sys.executable, str(bad_script)],
    )
    assert code3 == 3

    # Exit 4: PARTIAL (parse failure log)
    partial_script = tmp_path / "sim_partial.py"
    partial_script.write_text(
        "import json, pathlib, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        "print('Failed to parse file: app/main.py - syntax error')\n"
        "sarif = {'version': '2.1.0', 'runs': [{'results': []}]}\n"
        "(out / 'report.sarif').write_text(json.dumps(sarif))\n"
        "summary = {'filesScanned': 1, 'findingsCount': 0}\n"
        "(out / 'scan_summary.json').write_text(json.dumps(summary))\n",
        encoding="utf-8",
    )
    code4, _lines4, _ = execute_audit(
        repo,
        output_dir=tmp_path / "out_4",
        config_path=_make_cfg(),
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(partial_script), str(out)],
    )
    assert code4 == 4

    # Exit 5: WRITE_ERROR overrides original exit code (0 -> 5) and preserves original status
    blocked_out = tmp_path / "blocked_file"
    blocked_out.write_text("not a directory", encoding="utf-8")
    code5, lines5, _ = execute_audit(
        repo,
        output_dir=blocked_out,
        config_path=_make_cfg(),
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(ok_script), str(out)],
    )
    assert code5 == 5
    assert any("original_status=COMPLETED" in line for line in lines5)


def test_doctor_mixed_experiment_yaml_and_local_fail_blocks_check_api(tmp_path: Path) -> None:
    fake_yasa, fake_uast = _make_fake_binaries(tmp_path)
    mixed_cfg = tmp_path / "mixed.yaml"
    mixed_cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(fake_yasa),
                "uast4py_path": str(fake_uast),
                "eval_max_llm_calls": 40,
                "eval_max_total_tokens": 200000,
                "evolve_max_llm_calls": 60,
                "evolve_max_total_tokens": 300000,
                "cache_path": str(tmp_path / "cache" / "gw.db"),
            }
        ),
        encoding="utf-8",
    )
    code, lines = execute_doctor(config_path=mixed_cfg, base_dir=REPO_ROOT)
    assert code == 0
    assert any("0.2.30-inner-dev" in line for line in lines)

    # Unknown key still rejected without echoing secret value
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(fake_yasa),
                "uast4py_path": str(fake_uast),
                "unknown_key": "sk-never-echo-9999",
            }
        ),
        encoding="utf-8",
    )
    code_bad, lines_bad = execute_doctor(config_path=bad_cfg, base_dir=REPO_ROOT)
    assert code_bad == 2
    assert "sk-never-echo-9999" not in "\n".join(lines_bad)

    # Local check failure blocks --check-api completely (0 HTTP requests)
    broken_cfg = tmp_path / "broken.yaml"
    broken_cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(tmp_path / "missing_yasa"),
                "uast4py_path": str(fake_uast),
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "gpt-test"}],
            }
        ),
        encoding="utf-8",
    )
    http_calls = 0

    def counting_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})

    code_block, lines_block = execute_doctor(
        config_path=broken_cfg,
        base_dir=REPO_ROOT,
        check_api=True,
        transport=httpx.MockTransport(counting_handler),
    )
    assert code_block == 2
    assert http_calls == 0
    assert any("Skipped network probe" in line for line in lines_block)


def test_doctor_cli_endpoint_overrides_and_symlink_output_rejected(tmp_path: Path) -> None:
    fake_yasa, fake_uast = _make_fake_binaries(tmp_path)
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(fake_yasa),
                "uast4py_path": str(fake_uast),
                "cache_path": str(tmp_path / "cache" / "gw.db"),
            }
        ),
        encoding="utf-8",
    )
    # Missing pair flag exits 2
    res_bad = CLI.invoke(
        app,
        ["doctor", "--config", str(cfg), "--fast-base-url", "http://127.0.0.1:3425/v1"],
    )
    assert res_bad.exit_code == 2

    # Valid CLI endpoint override works
    res_ok = CLI.invoke(
        app,
        [
            "doctor",
            "--config",
            str(cfg),
            "--fast-base-url",
            "http://127.0.0.1:3425/v1",
            "--fast-model",
            "gpt-fast-cli",
            "--strong-base-url",
            "http://127.0.0.1:3425/v1",
            "--strong-model",
            "gpt-strong-cli",
        ],
    )
    assert res_ok.exit_code == 0
    assert "fast_endpoints=1 strong_endpoints=1" in res_ok.output

    # Symlink output_dir rejected BEFORE audit or any writes
    repo = _seed_repo(tmp_path)
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    link_out = tmp_path / "link_out"
    link_out.symlink_to(real_out)
    code_link, lines_link, rep_link = execute_audit(
        repo,
        output_dir=link_out,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_binary_check=True,
    )
    assert code_link == 2
    assert rep_link is None
    assert list(real_out.iterdir()) == []
    assert any("symlink" in line.lower() for line in lines_link)


def test_doctor_typescript_mode_skips_uast4py_and_loads_jsts_rules(tmp_path: Path) -> None:
    fake_yasa, _ = _make_fake_binaries(tmp_path)
    cfg = tmp_path / "ts_cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_path": str(fake_yasa),
                "uast4py_path": str(tmp_path / "nonexistent_uast4py"),
                "cache_path": str(tmp_path / "cache" / "ts.db"),
            }
        ),
        encoding="utf-8",
    )
    res = CLI.invoke(app, ["doctor", "--config", str(cfg), "--language", "typescript"])
    assert res.exit_code == 0
    assert "JS/TS mode, no uast4py needed" in res.output
    assert "OK   [rules]" in res.output
