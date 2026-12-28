"""Task 6.2 Required Gate: Local WSL2 real YASA controlled RSI evolution integration."""

from __future__ import annotations

import json
import os
import shutil
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
import yaml

from yasa_agent.cli import execute_evolve
from yasa_agent.config import Settings
from yasa_agent.eval.models import EvolutionRunReport
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
OFFLINE_MANIFEST = REPO_ROOT / "benchmarks" / "offline_mvp_pairs" / "manifest.yaml"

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


class _SvgCheck(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.svgs = 0
        self.scripts = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "svg":
            self.svgs += 1
        elif tag == "script":
            self.scripts += 1


def _mock_critic_for_real_yasa(req: httpx.Request) -> httpx.Response:
    prompt = json.loads(req.content)["messages"][0]["content"]
    # Post-patch fixtures use explicit allowlists / constant dicts -> FALSE_POSITIVE
    is_patched = any(
        marker in prompt
        for marker in (
            "ALLOWED_HOSTS",
            "ALLOWED_DOCS",
            "ALLOWED =",
            "COMMANDS =",
            "FILES =",
            "ENDPOINTS =",
            "JOBS =",
            "REPORTS =",
            "URLS =",
        )
    )
    if is_patched:
        payload = {
            "status": "FALSE_POSITIVE",
            "confidence": 0.94,
            "falsification_summary": "Input is mapped via a constant allowlist before sink.",
            "evidence": [
                {
                    "file_path": "app/helper.py",
                    "start_line": 3,
                    "end_line": 6,
                    "symbol_or_quote": "=",
                    "reason": "Constant allowlist dictionary constrains sink argument",
                }
            ],
            "checklist": [],
            "remediation_suggestion": "No remediation required.",
        }
    else:
        sym = "os.system"
        line = 5
        for cand in (
            "shell_exec_tool",
            "urllib.request.urlopen",
            "requests.get",
            "io.open",
            "open(",
            "os.system",
        ):
            if cand in prompt:
                sym = cand.rstrip("(")
                break
        for raw_line in prompt.splitlines():
            if sym in raw_line and raw_line.startswith("L000"):
                line = int(raw_line[1:5])
                break
        payload = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.94,
            "falsification_summary": "Untrusted FastAPI parameter reaches sink without validation.",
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
                    "question": "Is this route reachable by untrusted callers?",
                    "file_path": "app/routes.py",
                    "line": 7,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": "Restrict input via strict allowlist.",
        }
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 120, "completion_tokens": 60, "total_tokens": 180},
        },
    )


def test_real_yasa_controlled_rsi_improves_train_and_holdout_in_isolated_project(
    tmp_path: Path, monkeypatch: object
) -> None:
    # Run in an isolated temporary project copy so the main repo's artifacts/ is NEVER mutated!
    temp_project = tmp_path / "isolated_project"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", temp_project / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", temp_project / "artifacts" / "playbooks")

    caller_cwd = tmp_path / "caller_cwd"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    before_repo_artifacts = compute_directory_fingerprint(REPO_ROOT / "artifacts")
    before_dataset = compute_directory_fingerprint(OFFLINE_MANIFEST.parent)

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "yasa_mem_limit_delta_mb": 512,
                "yasa_timeout_seconds": 60,
                "evolve_max_llm_calls": 100,
                "evolve_max_total_tokens": 500_000,
                "cache_path": str(tmp_path / "cache" / "wsl_rsi.db"),
            }
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "eval_runs"
    code, lines, report = execute_evolve(
        OFFLINE_MANIFEST,
        output_dir=out_dir,
        config_path=cfg,
        max_rounds=1,
        dry_run=False,
        base_dir=temp_project,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_critic_for_real_yasa),
    )

    assert code in {0, 4}, "\n".join(lines)  # PARTIAL due to real uast4py parse failure sample
    assert report is not None
    assert report.yasa_version is not None
    assert report.initial_baseline is not None
    assert report.final_baseline is not None
    # Round 1 adds shell_exec_tool from Train -> improves Train & Holdout on REAL YASA!
    assert report.final_baseline.train.recall > report.initial_baseline.train.recall
    assert report.final_baseline.train.f1 > report.initial_baseline.train.f1
    assert report.final_baseline.holdout.recall > report.initial_baseline.holdout.recall
    assert report.final_baseline.holdout.f1 > report.initial_baseline.holdout.f1
    assert report.final_baseline.holdout.post_patch_fp == 0
    assert len(report.rounds) == 1
    assert report.rounds[0].decision == "ACCEPTED"
    assert report.rounds[0].committed is True
    # Parse failure gap exported as upstream lead
    assert any(lead.case_id == "train-engine-parse-gap" for lead in report.upstream_leads)
    # Candidate was committed ONLY to temp_project, NOT to REPO_ROOT!
    assert "shell_exec_tool" in (
        temp_project / "artifacts" / "rules" / "python_mvp_cwe.json"
    ).read_text(encoding="utf-8")
    assert compute_directory_fingerprint(REPO_ROOT / "artifacts") == before_repo_artifacts
    assert compute_directory_fingerprint(OFFLINE_MANIFEST.parent) == before_dataset
    assert not (caller_cwd / "logs").exists()
    assert not (temp_project / "logs").exists()

    run_dir = out_dir / report.run_id
    EvolutionRunReport.model_validate_json(
        (run_dir / "evolution_report.json").read_text(encoding="utf-8")
    )
    html = (run_dir / "evolution_report.html").read_text(encoding="utf-8")
    chk = _SvgCheck()
    chk.feed(html)
    assert chk.svgs >= 1 and chk.scripts == 0
    assert "train-engine-parse-gap" in (run_dir / "yasa_engine_leads.md").read_text(
        encoding="utf-8"
    )
