"""Task 7.1 Required Gate: Deterministic offline E2E regression with fixtures & mock gateway."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import yaml

from yasa_agent.cli import execute_audit
from yasa_agent.models import AuditReport
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _seed_fixture_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "demo_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        "\n".join(
            [
                "from app.helper import execute_host",
                "",
                "",
                "# route definition",
                "# line 5",
                "# line 6",
                "# line 7",
                "def run_ping(host: str):",
                "    # calls helper",
                "    return execute_host(host)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "app" / "helper.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                "",
                "# helper",
                "# line 5",
                "# line 6",
                "# line 7",
                "# line 8",
                "# line 9",
                "def execute_host(host: str):",
                "    cmd = f'ping -c 1 {host}'",
                "    return os.system(cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_routes.py").write_text("def test_noop():\n    pass\n", encoding="utf-8")
    return repo


def test_offline_e2e_completed_repeat_cache_hit_and_zero_repo_mutation(tmp_path: Path) -> None:
    repo = _seed_fixture_repo(tmp_path)
    before = compute_directory_fingerprint(repo)

    sim_engine = tmp_path / "sim_yasa_fixture.py"
    sim_engine.write_text(
        "import pathlib, shutil, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        f"shutil.copyfile({str(FIXTURES_DIR / 'sample_report.sarif')!r}, out / 'report.sarif')\n"
        f"shutil.copyfile({str(FIXTURES_DIR / 'sample_scan_summary.json')!r}, "
        "out / 'scan_summary.json')\n",
        encoding="utf-8",
    )

    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "fast": [{"base_url": "http://127.0.0.1:3425/v1", "model": "fast-mock"}],
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "strong-mock"}],
                "cache_path": str(tmp_path / "cache" / "e2e.db"),
            }
        ),
        encoding="utf-8",
    )

    http_calls = 0

    def mock_handler(req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        body = json.loads(req.content)
        if body["model"] == "fast-mock":
            payload = {
                "drop_as_false_positive": False,
                "confidence": 0.3,
                "reason": "Requires deep critic review",
            }
        else:
            payload = {
                "status": "HIGH_CONFIDENCE",
                "confidence": 0.94,
                "falsification_summary": "External host reaches os.system without sanitizer.",
                "evidence": [
                    {
                        "file_path": "app/helper.py",
                        "start_line": 12,
                        "end_line": 12,
                        "symbol_or_quote": "os.system(cmd)",
                        "reason": "Direct shell command execution sink",
                    }
                ],
                "checklist": [
                    {
                        "question": "Is run_ping exposed to untrusted external input?",
                        "file_path": "app/routes.py",
                        "line": 8,
                        "expected_if_vulnerable": "YES",
                    },
                    {
                        "question": "Is host validated against a strict allowlist before line 12?",
                        "file_path": "app/helper.py",
                        "line": 11,
                        "expected_if_vulnerable": "NO",
                    },
                ],
                "remediation_suggestion": (
                    "Use subprocess.run(['ping', '-c', '1', host], shell=False)."
                ),
            }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 80, "total_tokens": 200},
            },
        )

    out_run1 = tmp_path / "report_run1"
    code1, _lines1, report1 = execute_audit(
        repo,
        output_dir=out_run1,
        config_path=cfg_path,
        base_dir=REPO_ROOT,
        transport=httpx.MockTransport(mock_handler),
        skip_binary_check=True,
        yasa_version_override="0.2.30-mock",
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_engine), str(out)],
    )
    assert code1 == 0
    assert report1 is not None
    assert report1.run_status == "COMPLETED"
    assert len(report1.findings) == 1
    assert report1.findings[0].duplicate_count == 2
    assert report1.findings[0].entrypoint_attr == "HTTP"
    assert len(report1.verdicts) == 1
    assert report1.verdicts[0].status == "HIGH_CONFIDENCE"
    assert report1.verdicts[0].verification_status == "PASSED"
    assert report1.telemetry.llm_calls_used == 2
    assert report1.telemetry.tokens_by_tier == {"fast": 200, "strong": 200}
    assert report1.telemetry.usage_status == "actual"
    assert http_calls == 2

    # Round-trip JSON + self-contained HTML & MD checks
    run_dir1 = out_run1 / report1.run_id
    loaded = AuditReport.model_validate_json(
        (run_dir1 / "audit_report.json").read_text(encoding="utf-8")
    )
    assert loaded.run_id == report1.run_id
    html = (run_dir1 / "audit_report.html").read_text(encoding="utf-8")
    md = (run_dir1 / "audit_report.md").read_text(encoding="utf-8")
    assert "os.system(cmd)" in html
    assert "os.system(cmd)" in md
    assert "http://" not in html and "https://" not in html

    # Second identical run hits SQLite cache with ZERO new HTTP calls and ZERO new tokens
    out_run2 = tmp_path / "report_run2"
    code2, _lines2, report2 = execute_audit(
        repo,
        output_dir=out_run2,
        config_path=cfg_path,
        base_dir=REPO_ROOT,
        transport=httpx.MockTransport(mock_handler),
        skip_binary_check=True,
        yasa_version_override="0.2.30-mock",
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_engine), str(out)],
    )
    assert code2 == 0
    assert report2 is not None
    assert http_calls == 2  # Zero additional HTTP requests!
    assert report2.telemetry.llm_calls_used == 0
    assert report2.telemetry.cache_hits == 2
    assert report2.verdicts[0].cache_hit is True
    assert compute_directory_fingerprint(repo) == before


def test_offline_e2e_partial_and_failed_reports(tmp_path: Path) -> None:
    repo = _seed_fixture_repo(tmp_path)
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(
        yaml.safe_dump({"cache_path": str(tmp_path / "cache" / "partial.db")}),
        encoding="utf-8",
    )

    # Partial run: offline mode with findings -> exit 4 + diagnostic reports written
    sim_engine = tmp_path / "sim_partial.py"
    sim_engine.write_text(
        "import pathlib, shutil, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        f"print({(FIXTURES_DIR / 'sample_parse_failures.log').read_text(encoding='utf-8')!r})\n"
        f"shutil.copyfile({str(FIXTURES_DIR / 'sample_report.sarif')!r}, out / 'report.sarif')\n"
        f"shutil.copyfile({str(FIXTURES_DIR / 'sample_scan_summary.json')!r}, "
        "out / 'scan_summary.json')\n",
        encoding="utf-8",
    )
    out_partial = tmp_path / "out_partial"
    code_p, _lines_p, rep_p = execute_audit(
        repo,
        output_dir=out_partial,
        config_path=cfg_path,
        base_dir=REPO_ROOT,
        offline=True,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_engine), str(out)],
    )
    assert code_p == 4
    assert rep_p is not None
    assert rep_p.run_status == "PARTIAL"
    assert len(rep_p.scan_diagnostics.parse_failures) == 2
    assert rep_p.verdicts[0].status == "BUDGET_SKIPPED"
    assert (out_partial / rep_p.run_id / "audit_report.html").is_file()

    # Failed run: missing SARIF & summary -> INVALID_OUTPUT -> exit 3 + diagnostic report
    sim_empty_fail = tmp_path / "sim_invalid.py"
    sim_empty_fail.write_text("pass\n", encoding="utf-8")
    out_fail = tmp_path / "out_fail"
    code_f, _lines_f, rep_f = execute_audit(
        repo,
        output_dir=out_fail,
        config_path=cfg_path,
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_empty_fail), str(out)],
    )
    assert code_f == 3
    assert rep_f is not None
    assert rep_f.run_status == "INVALID_OUTPUT"
    assert (out_fail / rep_f.run_id / "audit_report.json").is_file()
