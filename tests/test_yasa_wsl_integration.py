"""Task 7.2 Required Gate: Local WSL2 real YASA integration tests (skipped when binary absent)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest
import yaml

from yasa_agent.cli import execute_audit, execute_doctor
from yasa_agent.config import Settings
from yasa_agent.models import AuditReport
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_SETTINGS = Settings()
_REAL_YASA_AVAILABLE = (
    _DEFAULT_SETTINGS.yasa_path.is_file()
    and os.access(_DEFAULT_SETTINGS.yasa_path, os.X_OK)
    and _DEFAULT_SETTINGS.uast4py_path.is_file()
    and os.access(_DEFAULT_SETTINGS.uast4py_path, os.X_OK)
)

pytestmark = pytest.mark.skipif(
    not _REAL_YASA_AVAILABLE,
    reason="Local Linux YASA binary not accessible in current environment",
)


def _seed_fastapi_target(repo: Path, *, include_parse_failure: bool = False) -> None:
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        "\n".join(
            [
                "from fastapi import FastAPI",
                "from app.helper import run_cmd, read_file, fetch_url",
                "",
                "app = FastAPI()",
                "",
                "@app.get('/ping')",
                "def ping(host: str):",
                "    return run_cmd(host)",
                "",
                "@app.get('/doc')",
                "def doc(name: str):",
                "    return read_file(name)",
                "",
                "@app.get('/fetch')",
                "def fetch(url: str):",
                "    return fetch_url(url)",
                "",
                "@app.get('/safe')",
                "def safe():",
                "    return run_cmd('127.0.0.1')",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "app" / "helper.py").write_text(
        "\n".join(
            [
                "import os",
                "import urllib.request",
                "",
                "def run_cmd(host: str):",
                "    return os.system('ping -c 1 ' + host)",
                "",
                "def read_file(name: str):",
                "    return open(name).read()",
                "",
                "def fetch_url(url: str):",
                "    return urllib.request.urlopen(url).read()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_noise.py").write_text(
        "import os\ndef test_dummy(x):\n    os.system(x)\n",
        encoding="utf-8",
    )
    if include_parse_failure:
        (repo / "app" / "bad_syntax.py").write_text(
            "def broken():\n    try:\n        x = 1\n    except ValueError, KeyError:\n"
            "        pass\n",
            encoding="utf-8",
        )


def test_real_yasa_doctor_and_synthetic_fastapi_end_to_end(
    tmp_path: Path, monkeypatch: object
) -> None:
    caller_cwd = tmp_path / "caller_cwd"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "yasa_mem_limit_delta_mb": 512,
                "yasa_timeout_seconds": 60,
                "cache_path": str(tmp_path / "cache" / "real_yasa.db"),
            }
        ),
        encoding="utf-8",
    )

    doc_code, doc_lines = execute_doctor(config_path=cfg, base_dir=REPO_ROOT)
    assert doc_code == 0, "\n".join(doc_lines)
    assert not (caller_cwd / "logs").exists()

    repo = tmp_path / "fastapi_target"
    _seed_fastapi_target(repo, include_parse_failure=False)
    before = compute_directory_fingerprint(repo)

    def mock_critic(req: httpx.Request) -> httpx.Response:
        prompt = json.loads(req.content)["messages"][0]["content"]
        if "os.system" in prompt:
            line, sym = 5, "os.system"
            rem = "Use subprocess.run(['ping', '-c', '1', host], shell=False)."
        elif "open(name)" in prompt:
            line, sym = 8, "open(name)"
            rem = "Validate Path.resolve().is_relative_to(BASE_DIR) before opening."
        else:
            line, sym = 11, "urllib.request.urlopen(url)"
            rem = "Allowlist target hostnames and block private IP ranges before requesting."
        payload = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.93,
            "falsification_summary": "Verified direct external input reaching sink.",
            "evidence": [
                {
                    "file_path": "app/helper.py",
                    "start_line": line,
                    "end_line": line,
                    "symbol_or_quote": sym,
                    "reason": "Direct unvalidated sink invocation",
                }
            ],
            "checklist": [
                {
                    "question": "Is this FastAPI route reachable by untrusted users?",
                    "file_path": "app/routes.py",
                    "line": 7,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": rem,
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 150, "completion_tokens": 90, "total_tokens": 240},
            },
        )

    out_dir = tmp_path / "out_fastapi"
    code, lines, report = execute_audit(
        repo,
        output_dir=out_dir,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(mock_critic),
    )
    assert code == 0, "\n".join(lines)
    assert report is not None
    assert report.run_status == "COMPLETED"
    assert report.yasa_version is not None
    assert report.scan_diagnostics.mem_limit_env_mb == 512
    assert len(report.findings) == 3
    assert all(f.entrypoint_attr == "HTTP" for f in report.findings)
    assert all(f.duplicate_count == 2 for f in report.findings)
    assert all(len(f.hops) >= 3 for f in report.findings)
    assert all(v.status == "HIGH_CONFIDENCE" for v in report.verdicts)
    assert all(v.verification_status == "PASSED" for v in report.verdicts)
    assert report.telemetry.hallucination_rejected_count == 0
    # Zero pollution in target repo and caller cwd
    assert not (caller_cwd / "logs").exists()
    assert not (repo / "logs").exists()
    assert compute_directory_fingerprint(repo) == before
    # Reports valid & offline-readable
    run_dir = out_dir / report.run_id
    AuditReport.model_validate_json((run_dir / "audit_report.json").read_text(encoding="utf-8"))
    html = (run_dir / "audit_report.html").read_text(encoding="utf-8")
    md = (run_dir / "audit_report.md").read_text(encoding="utf-8")
    assert "os.system" in html and "os.system" in md
    assert "http://" not in html and "https://" not in html


def test_real_yasa_discloses_parse_failure_and_marks_partial(
    tmp_path: Path, monkeypatch: object
) -> None:
    caller_cwd = tmp_path / "caller_partial"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    repo = tmp_path / "repo_with_parse_failure"
    _seed_fastapi_target(repo, include_parse_failure=True)
    before = compute_directory_fingerprint(repo)

    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        yaml.safe_dump({"cache_path": str(tmp_path / "cache" / "partial.db")}),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_partial"
    code, lines, report = execute_audit(
        repo,
        output_dir=out_dir,
        config_path=cfg,
        base_dir=REPO_ROOT,
        offline=True,
    )
    assert code == 4, "\n".join(lines)
    assert report is not None
    assert report.run_status == "PARTIAL"
    assert "app/bad_syntax.py" in report.scan_diagnostics.parse_failures
    assert not (caller_cwd / "logs").exists()
    assert not (repo / "logs").exists()
    assert compute_directory_fingerprint(repo) == before
    html = (out_dir / report.run_id / "audit_report.html").read_text(encoding="utf-8")
    assert "app/bad_syntax.py" in html
