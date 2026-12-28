"""Task 5.2 Required Gate: Real WSL2 YASA 0.2.30 dual-channel & agentic JS/TS RSI integration."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import httpx
import pytest
import yaml

from yasasa.cli import execute_audit
from yasasa.config import Settings
from yasasa.eval.config import load_experiment_config
from yasasa.eval.dataset import load_benchmark_manifest
from yasasa.rsi.engine import run_controlled_evolution
from yasasa.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_SETTINGS = Settings()
_REAL_YASA_AVAILABLE = _DEFAULT_SETTINGS.yasa_path.is_file() and os.access(
    _DEFAULT_SETTINGS.yasa_path, os.X_OK
)
_REAL_UAST4PY_AVAILABLE = _DEFAULT_SETTINGS.uast4py_path.is_file() and os.access(
    _DEFAULT_SETTINGS.uast4py_path, os.X_OK
)

pytestmark = pytest.mark.skipif(
    not (_REAL_YASA_AVAILABLE and _REAL_UAST4PY_AVAILABLE),
    reason="Local Linux YASA/uast4py binaries not accessible in current environment",
)


def test_real_wsl_yasa_pure_python_lib_zero_findings_triggers_channel_b_reverse_trace(
    tmp_path: Path,
) -> None:
    """Task 5.2 item 1: pure Python library (0 framework entrypoints) -> Channel B -> Agent."""
    repo = tmp_path / "pure_py_lib"
    (repo / "mylib").mkdir(parents=True)
    (repo / "mylib" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "mylib" / "exec_mod.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "",
                "def run_git(ref: str) -> bytes:",
                "    return subprocess.check_output('git rev-parse ' + ref, shell=True)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "mylib" / "api.py").write_text(
        "\n".join(
            [
                "from mylib.exec_mod import run_git",
                "",
                "def resolve_remote_ref(untrusted_ref: str) -> bytes:",
                "    return run_git(untrusted_ref)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    before_fp = compute_directory_fingerprint(repo)

    cfg = tmp_path / "py_lib.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "sink_fallback_mode": "auto",
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "cache_path": str(tmp_path / "cache" / "pylib.db"),
            }
        ),
        encoding="utf-8",
    )

    turn = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
        payload = json.loads(req.content.decode("utf-8"))
        if turn == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "find_ref_1",
                                        "type": "function",
                                        "function": {
                                            "name": "find_references",
                                            "arguments": json.dumps({"symbol": "run_git"}),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 90, "completion_tokens": 25, "total_tokens": 115},
                },
            )
        tool_obs = "\n".join(m["content"] for m in payload["messages"] if m.get("role") == "tool")
        assert "mylib/api.py" in tool_obs
        verdict = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.94,
            "falsification_summary": (
                "Confirmed via find_references that resolve_remote_ref forwards untrusted_ref "
                "into run_git -> subprocess.check_output(..., shell=True)."
            ),
            "evidence": [
                {
                    "file_path": "mylib/api.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "run_git(untrusted_ref)",
                    "reason": "Public API forwards untrusted_ref to run_git.",
                },
                {
                    "file_path": "mylib/exec_mod.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": (
                        "subprocess.check_output('git rev-parse ' + ref, shell=True)"
                    ),
                    "reason": "Unsanitized shell=True command execution.",
                },
            ],
            "checklist": [
                {
                    "question": "Can untrusted network callers supply untrusted_ref?",
                    "file_path": "mylib/api.py",
                    "line": 3,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": (
                "Use subprocess.check_output(['git', 'rev-parse', '--', ref], shell=False)."
            ),
        }
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "verdict_1",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": json.dumps(verdict),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 140, "completion_tokens": 60, "total_tokens": 200},
            },
        )

    out_dir = tmp_path / "py_lib_out"
    code, _lines, report = execute_audit(
        repo,
        output_dir=out_dir,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        cli_overrides={"language": "python"},
        transport=httpx.MockTransport(handler),
    )

    assert code == 0
    assert report is not None
    assert report.run_status == "COMPLETED"
    assert len(report.findings) == 1
    assert report.findings[0].checker_id == "deterministic_sink_fallback"
    assert report.verdicts[0].status == "HIGH_CONFIDENCE"
    assert report.verdicts[0].verification_status == "PASSED"
    assert (
        out_dir / report.run_id / "advisories" / f"{report.verdicts[0].finding_id}.md"
    ).is_file()
    assert compute_directory_fingerprint(repo) == before_fp


def test_real_wsl_yasa_jsts_bounded_evolution_agent_structured_patch_gate(
    tmp_path: Path,
) -> None:
    """Task 5.2 item 2: real JS/TS YASA 0.2.30 + BoundedEvolutionAgent structured patch gate."""
    work = tmp_path / "work"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")

    manifest_cases = []
    for cid, split in (("ts_train", "train"), ("ts_holdout", "holdout")):
        pre = tmp_path / "ds" / cid / "pre" / "src"
        post = tmp_path / "ds" / cid / "post" / "src"
        pre.mkdir(parents=True)
        post.mkdir(parents=True)
        (pre / "route.ts").write_text(
            "\n".join(
                [
                    "import express from 'express';",
                    "const app = express();",
                    "app.get('/run', (req: any, res: any) => {",
                    "  const cmd = req.query.cmd;",
                    "  res.send(customShellExec('ctx', cmd));",
                    "});",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (post / "route.ts").write_text(
            "\n".join(
                [
                    "import express from 'express';",
                    "const app = express();",
                    "app.get('/run', (_req: any, res: any) => {",
                    "  res.send('safe');",
                    "});",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        manifest_cases.append(
            {
                "case_id": cid,
                "split": split,
                "language": "typescript",
                "cwe_tag": "CWE-78:CommandInjection",
                "source_kind": "local_dir",
                "pre_patch_ref": f"ds/{cid}/pre",
                "post_patch_ref": f"ds/{cid}/post",
                "target_file": "src/route.ts",
                "target_lines": [4, 5],
            }
        )

    mpath = tmp_path / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump(
            {"dataset_name": "wsl_jsts_evo", "line_tolerance": 5, "cases": manifest_cases}
        ),
        encoding="utf-8",
    )
    bench = load_benchmark_manifest(mpath)

    def handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        tools = [t["function"]["name"] for t in payload.get("tools", [])]
        if "submit_patch_proposal" in tools:
            ts_proposal = {
                "patch_kind": "rule_json",
                "target_rel_path": "artifacts/rules/js_ts_mvp_cwe.json",
                "operation": "add_sink",
                "fsig": "customShellExec",
                "args": [1],
                "attribute": "CWE-78:CommandInjection",
                "rationale": "Second arg cmd is tainted.",
            }
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "evo_ts_1",
                                        "type": "function",
                                        "function": {
                                            "name": "submit_patch_proposal",
                                            "arguments": json.dumps(ts_proposal),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 110, "completion_tokens": 45, "total_tokens": 155},
                },
            )
        verdict = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.95,
            "falsification_summary": "Confirmed req.query.cmd flows to customShellExec arg 1.",
            "evidence": [
                {
                    "file_path": "src/route.ts",
                    "start_line": 5,
                    "end_line": 5,
                    "symbol_or_quote": "customShellExec('ctx', cmd)",
                    "reason": "Untrusted cmd passed into customShellExec.",
                }
            ],
            "checklist": [
                {
                    "question": "Is GET /run exposed to external users?",
                    "file_path": "src/route.ts",
                    "line": 3,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": "Validate cmd against a fixed allowlist.",
        }
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "verdict_ts_1",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": json.dumps(verdict),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 55, "total_tokens": 155},
            },
        )

    exp_cfg = load_experiment_config(
        cli={
            "language": "typescript",
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
            "proposer_mode": "agent",
            "evolve_max_llm_calls": 40,
            "cache_path": tmp_path / "cache" / "wsl_jsts_evo.db",
        }
    )
    rep = run_controlled_evolution(
        bench,
        exp_cfg,
        repo_root=work,
        max_rounds=1,
        dry_run=False,
        skip_prefilter=True,
        transport=httpx.MockTransport(handler),
    )

    assert rep.run_status == "COMPLETED"
    assert rep.rounds[0].decision == "ACCEPTED"
    assert rep.rounds[0].committed is True
    assert rep.initial_baseline is not None and rep.final_baseline is not None
    assert rep.final_baseline.train.f1 > rep.initial_baseline.train.f1
    assert rep.final_baseline.holdout.f1 > rep.initial_baseline.holdout.f1
