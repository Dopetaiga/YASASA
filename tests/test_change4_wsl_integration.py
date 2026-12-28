"""Task 5.2 Required Gate: Real WSL2 YASA 0.2.30 JS/TS + sharding + PDEATHSIG integration."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import yaml

from yasa_agent.cli import execute_audit
from yasa_agent.config import Settings
from yasa_agent.models import AuditReport
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_SETTINGS = Settings()
_REAL_YASA_AVAILABLE = _DEFAULT_SETTINGS.yasa_path.is_file() and os.access(
    _DEFAULT_SETTINGS.yasa_path, os.X_OK
)

pytestmark = pytest.mark.skipif(
    not _REAL_YASA_AVAILABLE,
    reason="Local Linux YASA binary not accessible in current environment",
)

_WSL_TS_ENV_SENTINEL = "WslTsEnvSentinelSecret777"
_WSL_TS_SEC_SENTINEL = "WslTsSecretsFileSentinel888"


def _seed_wsl_ts_monorepo(repo: Path) -> None:
    (repo / "packages" / "api" / "src").mkdir(parents=True)
    (repo / "packages" / "worker" / "src").mkdir(parents=True)
    (repo / "node_modules" / "ignored_dep").mkdir(parents=True)

    (repo / ".env").write_text(f"KEY={_WSL_TS_ENV_SENTINEL}\n", encoding="utf-8")
    (repo / "packages" / "api" / "src" / "secrets.ts").write_text(
        f"export const SECRET = '{_WSL_TS_SEC_SENTINEL}';\n",
        encoding="utf-8",
    )
    (repo / "node_modules" / "ignored_dep" / "index.js").write_text("module.exports = {};\n")

    (repo / "packages" / "api" / "src" / "execHelper.ts").write_text(
        "\n".join(
            [
                "import { exec } from 'child_process';",
                "export const ALLOWED_CMDS = ['status'];",
                "export function runShell(cmd: string) {",
                "  return exec('echo ' + cmd);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "packages" / "api" / "src" / "route.ts").write_text(
        "\n".join(
            [
                "import express from 'express';",
                "import { runShell } from './execHelper';",
                "const app = express();",
                "app.get('/ping', (req: any, res: any) => {",
                "  const host = req.query.host;",
                "  res.send(runShell(host));",
                "});",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "packages" / "worker" / "src" / "safe.ts").write_text(
        "export function noop(x: string): number {\n  return x.length;\n}\n",
        encoding="utf-8",
    )


def test_real_wsl_yasa_jsts_sharded_agent_audit_zero_uast4py(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "wsl_ts_monorepo"
    _seed_wsl_ts_monorepo(repo)
    before_fp = compute_directory_fingerprint(repo)

    caller_cwd = tmp_path / "caller_cwd"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)

    cache_db = tmp_path / "cache" / "wsl_ts.db"
    cfg = tmp_path / "wsl_ts.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                # Point uast4py_path to nonexistent file to prove JS/TS needs zero uast4py
                "uast4py_path": str(tmp_path / "no_uast4py_needed"),
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "gpt-6.2-sol"}],
                "cache_path": str(cache_db),
            }
        ),
        encoding="utf-8",
    )

    recorded_bodies: list[str] = []
    call_counter = 0

    def mock_tools_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_counter
        call_counter += 1
        body = request.content.decode("utf-8")
        recorded_bodies.append(body)
        payload = json.loads(body)
        tool_msgs = [m for m in payload["messages"] if m.get("role") == "tool"]

        if not tool_msgs:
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
                                        "id": f"deny_{call_counter}",
                                        "type": "function",
                                        "function": {
                                            "name": "read_file_lines",
                                            "arguments": json.dumps(
                                                {
                                                    "file_path": "packages/api/src/secrets.ts",
                                                    "start_line": 1,
                                                    "end_line": 5,
                                                }
                                            ),
                                        },
                                    },
                                    {
                                        "id": f"sym_{call_counter}",
                                        "type": "function",
                                        "function": {
                                            "name": "read_symbol_definition",
                                            "arguments": json.dumps(
                                                {
                                                    "symbol": "ALLOWED_CMDS",
                                                    "file_path": "packages/api/src/execHelper.ts",
                                                }
                                            ),
                                        },
                                    },
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
                },
            )

        joined_tools = "\n".join(m["content"] for m in tool_msgs)
        assert "DENIED_POLICY" in joined_tools
        assert "ALLOWED_CMDS" in joined_tools

        verdict_args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.95,
            "falsification_summary": (
                "Confirmed cross-file TypeScript command injection from req.query.host "
                "into child_process.exec without allowlist enforcement."
            ),
            "evidence": [
                {
                    "file_path": "packages/api/src/route.ts",
                    "start_line": 5,
                    "end_line": 6,
                    "symbol_or_quote": "runShell(host)",
                    "reason": "Express route passes req.query.host to runShell.",
                },
                {
                    "file_path": "packages/api/src/execHelper.ts",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "exec('echo ' + cmd)",
                    "reason": "runShell passes untrusted cmd into child_process.exec.",
                },
            ],
            "checklist": [
                {
                    "question": "Is GET /ping exposed to untrusted clients?",
                    "file_path": "packages/api/src/route.ts",
                    "line": 4,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": (
                "Use child_process.execFile('echo', [cmd], { shell: false })."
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
                                    "id": f"verdict_{call_counter}",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": json.dumps(verdict_args),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 180, "completion_tokens": 80, "total_tokens": 260},
            },
        )

    out_dir = tmp_path / "wsl_ts_out"
    code, lines, report = execute_audit(
        repo,
        output_dir=out_dir,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        shard_by_subdir=True,
        cli_overrides={"language": "typescript", "audit_mode": "agent"},
        transport=httpx.MockTransport(mock_tools_handler),
    )

    assert code == 0
    assert report is not None
    assert report.run_status == "COMPLETED"
    assert report.schema_version == "1.1"
    assert len(report.findings) >= 1
    assert all(f.checker_id == "taint_flow_js_input" for f in report.findings)

    high = [v for v in report.verdicts if v.status == "HIGH_CONFIDENCE"]
    assert len(high) >= 1
    assert high[0].verification_status == "PASSED"
    run_dir = out_dir / report.run_id
    assert (run_dir / "advisories" / f"{high[0].finding_id}.md").is_file()
    AuditReport.model_validate_json((run_dir / "audit_report.json").read_text(encoding="utf-8"))

    for secret in (_WSL_TS_ENV_SENTINEL, _WSL_TS_SEC_SENTINEL):
        for blob in (
            "\n".join(lines),
            cache_db.read_bytes().decode("utf-8", errors="replace"),
            *recorded_bodies,
            *(p.read_text(encoding="utf-8") for p in out_dir.rglob("*") if p.is_file()),
        ):
            assert secret not in blob

    assert compute_directory_fingerprint(repo) == before_fp
    assert not (caller_cwd / "logs").exists()


def test_real_linux_pdeathsig_reaps_grandchild_on_parent_sigkill(tmp_path: Path) -> None:
    """Task 5.2 item 3: verify Linux PR_SET_PDEATHSIG(SIGKILL) prevents orphan children."""
    assert sys.platform.startswith("linux")

    pid_file = tmp_path / "wsl_grandchild.pid"
    parent_script = tmp_path / "wsl_parent_driver.py"
    parent_script.write_text(
        "import pathlib, sys\n"
        "from yasa_agent.runner.executor import run_isolated_subprocess\n"
        f"pid_file = pathlib.Path({str(pid_file)!r})\n"
        "child_code = (\n"
        "    'import os, pathlib, time; '\n"
        "    f'pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); '\n"
        "    'time.sleep(30)'\n"
        ")\n"
        "run_isolated_subprocess(\n"
        "    [sys.executable, '-c', child_code],\n"
        "    cwd=pid_file.parent,\n"
        "    env={'PATH': '/usr/bin:/bin'},\n"
        "    timeout_seconds=30.0,\n"
        ")\n",
        encoding="utf-8",
    )

    parent = subprocess.Popen([sys.executable, str(parent_script)])
    try:
        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pid_file.is_file(), "Grandchild failed to record PID"
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())

        os.kill(parent.pid, signal.SIGKILL)
        parent.wait(timeout=5.0)

        reap_deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < reap_deadline:
            try:
                os.kill(grandchild_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            status_path = Path(f"/proc/{grandchild_pid}/status")
            try:
                if "State:\tZ" in status_path.read_text(encoding="utf-8", errors="ignore"):
                    alive = False
                    break
            except OSError:
                alive = False
                break
            time.sleep(0.05)
        assert not alive, f"Grandchild PID {grandchild_pid} survived parent SIGKILL!"
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=5.0)
