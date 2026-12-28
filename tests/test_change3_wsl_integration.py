"""Task 6.2 Required Gate: Real WSL2 YASA 0.2.30 + Bounded Critic Agent integration test."""

from __future__ import annotations

import json
import os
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

_SENTINEL_ENV = "TopSecretWslEnv999888"
_SENTINEL_PY = "TopSecretWslSecretsPy777666"
_SENTINEL_LINK = "TopSecretWslDirSymlink555444"
_SENTINEL_HOST_KEY = "sk-wsl-host-env-secret-333222111"
_SENTINEL_CFG_KEY = "sk-wsl-cfg-api-secret-999000111"


def _seed_wsl_custom_runtime_fixture(repo: Path) -> None:
    (repo / "app").mkdir(parents=True)
    (repo / "secret_dir").mkdir(parents=True)
    (repo / ".env").write_text(f"API_SECRET={_SENTINEL_ENV}\n", encoding="utf-8")
    (repo / "app" / "secrets.py").write_text(f'TOKEN = "{_SENTINEL_PY}"\n', encoding="utf-8")
    (repo / "secret_dir" / "hidden.py").write_text(
        f'LINK_SECRET = "{_SENTINEL_LINK}"\n',
        encoding="utf-8",
    )
    (repo / "app" / "linked_dir").symlink_to(Path("..") / "secret_dir")

    (repo / "app" / "custom_runtime.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                "def shell_exec_tool(cmd: str) -> int:",
                "    return os.system('echo ' + cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "app" / "routes.py").write_text(
        "\n".join(
            [
                "from fastapi import FastAPI",
                "from app.custom_runtime import shell_exec_tool",
                "",
                "app = FastAPI()",
                "",
                "@app.get('/exec')",
                "def run_exec(cmd: str):",
                "    return shell_exec_tool(cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def test_real_wsl_yasa_agent_cross_file_investigation_and_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "wsl_c3_fixture"
    _seed_wsl_custom_runtime_fixture(repo)
    before_fp = compute_directory_fingerprint(repo)

    # Confirm real YASA + uast4py runs cleanly under minimal env whitelist with host keys isolated
    monkeypatch.setenv("OPENAI_API_KEY", _SENTINEL_HOST_KEY)
    caller_cwd = tmp_path / "caller_cwd"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)

    cache_db = tmp_path / "cache" / "wsl_c3.db"
    cfg = tmp_path / "wsl_c3.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [
                    {
                        "base_url": "http://127.0.0.1:3425/v1",
                        "model": "gpt-6.2-sol",
                        "api_key": _SENTINEL_CFG_KEY,
                        "reasoning_effort": "medium",
                    }
                ],
                "cache_path": str(cache_db),
            }
        ),
        encoding="utf-8",
    )

    recorded_bodies: list[str] = []
    turn_by_finding: dict[int, int] = {}
    call_counter = 0

    def mock_tools_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_counter
        call_counter += 1
        body_text = request.content.decode("utf-8")
        recorded_bodies.append(body_text)
        payload = json.loads(body_text)
        messages = payload["messages"]
        tool_msgs = [m for m in messages if m.get("role") == "tool"]

        if not tool_msgs:
            # Turn 1: attempt reading forbidden .env & linked dir AND legitimate symbol definition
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
                                        "id": f"call_deny_{call_counter}",
                                        "type": "function",
                                        "function": {
                                            "name": "read_file_lines",
                                            "arguments": json.dumps(
                                                {
                                                    "file_path": ".env",
                                                    "start_line": 1,
                                                    "end_line": 5,
                                                }
                                            ),
                                        },
                                    },
                                    {
                                        "id": f"call_sym_{call_counter}",
                                        "type": "function",
                                        "function": {
                                            "name": "read_symbol_definition",
                                            "arguments": json.dumps(
                                                {
                                                    "symbol": "shell_exec_tool",
                                                    "file_path": "app/routes.py",
                                                }
                                            ),
                                        },
                                    },
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165},
                },
            )

        # Turn 2: assert .env denied and custom_runtime.py returned
        joined_tools = "\n".join(m["content"] for m in tool_msgs)
        assert "DENIED_POLICY" in joined_tools
        assert "app/custom_runtime.py" in joined_tools
        assert "os.system" in joined_tools
        turn_by_finding[call_counter] = len(tool_msgs)

        verdict_args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.95,
            "falsification_summary": (
                "Confirmed cross-file taint flow from /exec route into "
                "shell_exec_tool calling os.system without sanitization."
            ),
            "evidence": [
                {
                    "file_path": "app/routes.py",
                    "start_line": 7,
                    "end_line": 8,
                    "symbol_or_quote": "shell_exec_tool(cmd)",
                    "reason": "FastAPI route forwards query parameter cmd to shell_exec_tool.",
                },
                {
                    "file_path": "app/custom_runtime.py",
                    "start_line": 3,
                    "end_line": 4,
                    "symbol_or_quote": "os.system('echo ' + cmd)",
                    "reason": "shell_exec_tool invokes os.system with unsanitized cmd.",
                },
            ],
            "checklist": [
                {
                    "question": "Is GET /exec exposed to untrusted users?",
                    "file_path": "app/routes.py",
                    "line": 6,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": (
                "Replace os.system with subprocess.run(['echo', cmd], shell=False)."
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
                                    "id": f"call_verdict_{call_counter}",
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
                "usage": {"prompt_tokens": 200, "completion_tokens": 90, "total_tokens": 290},
            },
        )

    out_dir = tmp_path / "wsl_out"
    code, lines, report = execute_audit(
        repo,
        output_dir=out_dir,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        cli_overrides={"audit_mode": "agent", "critic_max_steps": 5},
        transport=httpx.MockTransport(mock_tools_handler),
    )

    assert code == 0
    assert report is not None
    assert report.run_status == "COMPLETED"
    assert report.audit_mode == "agent"
    assert report.yasa_version and "0.2." in report.yasa_version
    assert len(report.findings) >= 1
    assert len(turn_by_finding) >= 1

    high_verdicts = [v for v in report.verdicts if v.status == "HIGH_CONFIDENCE"]
    assert len(high_verdicts) >= 1
    v0 = high_verdicts[0]
    assert v0.verification_status == "PASSED"
    assert v0.hallucination_rejected is False
    assert any(
        step.tool_name == "read_file_lines" and step.status_code == "DENIED_POLICY"
        for step in v0.investigation_trace
    )
    assert any(
        step.tool_name == "read_symbol_definition" and step.status_code == "OK"
        for step in v0.investigation_trace
    )

    # Advisory draft generated and linked
    run_dir = out_dir / report.run_id
    adv_file = run_dir / "advisories" / f"{v0.finding_id}.md"
    assert adv_file.is_file()
    md_text = (run_dir / "audit_report.md").read_text(encoding="utf-8")
    html_text = (run_dir / "audit_report.html").read_text(encoding="utf-8")
    assert f"advisories/{v0.finding_id}.md" in md_text
    assert f"advisories/{v0.finding_id}.md" in html_text
    AuditReport.model_validate_json((run_dir / "audit_report.json").read_text(encoding="utf-8"))

    # Zero sensitive leakage across all surfaces
    sentinels = (
        _SENTINEL_ENV,
        _SENTINEL_PY,
        _SENTINEL_LINK,
        _SENTINEL_HOST_KEY,
        _SENTINEL_CFG_KEY,
    )
    surfaces: list[tuple[str, str]] = [
        ("terminal", "\n".join(lines)),
        ("cache_db", cache_db.read_bytes().decode("utf-8", errors="replace")),
        ("audit_json", (run_dir / "audit_report.json").read_text(encoding="utf-8")),
        ("audit_md", md_text),
        ("audit_html", html_text),
        ("advisory_md", adv_file.read_text(encoding="utf-8")),
        *((f"http_{i}", b) for i, b in enumerate(recorded_bodies)),
    ]
    for name, content in surfaces:
        for secret in sentinels:
            assert secret not in content, f"Secret {secret!r} leaked in {name}"
    assert ".env" not in json.dumps([s.model_dump() for s in v0.investigation_trace])

    # Target repo unchanged and caller cwd has zero logs/ pollution
    assert compute_directory_fingerprint(repo) == before_fp
    assert not (caller_cwd / "logs").exists()
