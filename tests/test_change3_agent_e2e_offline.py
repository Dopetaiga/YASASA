"""Task 6.1 Required Gate: Deterministic offline E2E for Change 3 (single_shot vs agent & cache)."""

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


def _seed_custom_runtime_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "custom_runtime_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "custom_runtime.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                "def shell_exec_tool(cmd: str) -> int:",
                "    # Unsanitized execution wrapper discovered via read_symbol_definition",
                "    return os.system(cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "app" / "routes.py").write_text(
        "\n".join(
            [
                "from app.custom_runtime import shell_exec_tool",
                "",
                "def run_action(user_cmd: str) -> int:",
                "    # Route passes untrusted input directly to custom wrapper",
                "    return shell_exec_tool(user_cmd)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return repo


def _make_sim_yasa(tmp_path: Path, *, sink_rule: str = "os.system") -> Path:
    hop_1_text = "def run_action(user_cmd: str) -> int:"
    hop_2_text = "    return shell_exec_tool(user_cmd)"
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "taint_flow_python_input",
                        "message": {"text": "Custom wrapper taint flow"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///app/routes.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                        "sinkInfo": {
                            "sinkRule": sink_rule,
                            "sinkLine": 5,
                        },
                        "properties": {
                            "checkerId": "taint_flow_python_input",
                            "entrypoint": {
                                "filePath": "app/routes.py",
                                "functionName": "run_action",
                                "attribute": "HTTPHandler",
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
                                                            "snippet": {"text": hop_1_text},
                                                        },
                                                    }
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {
                                                            "uri": "file:///app/routes.py"
                                                        },
                                                        "region": {
                                                            "startLine": 5,
                                                            "snippet": {"text": hop_2_text},
                                                        },
                                                    }
                                                }
                                            },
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
    sarif_path = tmp_path / "custom_report.sarif"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    summary_path = tmp_path / "custom_summary.json"
    summary_path.write_text(
        json.dumps({"filesScanned": 2, "findingsCount": 1}),
        encoding="utf-8",
    )
    script = tmp_path / "sim_yasa_c3.py"
    script.write_text(
        "import pathlib, shutil, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        f"shutil.copyfile({str(sarif_path)!r}, out / 'report.sarif')\n"
        f"shutil.copyfile({str(summary_path)!r}, out / 'scan_summary.json')\n",
        encoding="utf-8",
    )
    return script


def test_single_shot_vs_agent_custom_runtime_and_advisory_drafts(tmp_path: Path) -> None:
    repo = _seed_custom_runtime_repo(tmp_path)
    before_fp = compute_directory_fingerprint(repo)
    sim_yasa = _make_sim_yasa(tmp_path)

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [
                    {
                        "base_url": "http://127.0.0.1:3425/v1",
                        "model": "gpt-6.2-sol",
                        "reasoning_effort": "medium",
                    }
                ],
                "cache_path": str(tmp_path / "cache" / "c3.db"),
            }
        ),
        encoding="utf-8",
    )

    # 1. single_shot sees only app/routes.py slice -> conservative FALSE_POSITIVE, 0 advisories
    single_shot_calls = 0

    def single_shot_handler(request: httpx.Request) -> httpx.Response:
        nonlocal single_shot_calls
        single_shot_calls += 1
        payload = json.loads(request.content.decode("utf-8"))
        assert payload.get("reasoning_effort") == "medium"
        assert "tools" not in payload
        ss_payload = {
            "status": "FALSE_POSITIVE",
            "confidence": 0.45,
            "falsification_summary": "shell_exec_tool implementation not visible in slice.",
            "evidence": [
                {
                    "file_path": "app/routes.py",
                    "start_line": 5,
                    "end_line": 5,
                    "symbol_or_quote": "shell_exec_tool(user_cmd)",
                    "reason": "Wrapper not shown in slice.",
                }
            ],
            "checklist": [],
            "remediation_suggestion": "Inspect shell_exec_tool.",
        }
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": json.dumps(ss_payload)}, "finish_reason": "stop"}
                ],
                "usage": {"prompt_tokens": 90, "completion_tokens": 45, "total_tokens": 135},
            },
        )

    out_ss = tmp_path / "out_single_shot"
    code_ss, _lines_ss, rep_ss = execute_audit(
        repo,
        output_dir=out_ss,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        cli_overrides={"audit_mode": "single_shot"},
        transport=httpx.MockTransport(single_shot_handler),
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_yasa), str(out)],
        skip_binary_check=True,
    )
    assert code_ss == 0
    assert rep_ss is not None
    assert rep_ss.audit_mode == "single_shot"
    assert single_shot_calls == 1
    assert rep_ss.verdicts[0].status == "FALSE_POSITIVE"
    assert not (out_ss / rep_ss.run_id / "advisories").exists()

    # 2. agent mode calls read_symbol_definition("shell_exec_tool") -> finds os.system
    agent_turns = 0

    def agent_handler(request: httpx.Request) -> httpx.Response:
        nonlocal agent_turns
        agent_turns += 1
        payload = json.loads(request.content.decode("utf-8"))
        assert payload.get("reasoning_effort") == "medium"
        assert "tools" in payload
        if agent_turns == 1:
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
                                        "id": "call_sym_1",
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
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 110, "completion_tokens": 30, "total_tokens": 140},
                },
            )
        # Verify tool result actually showed app/custom_runtime.py with os.system(cmd)
        tool_msgs = [m for m in payload["messages"] if m.get("role") == "tool"]
        assert len(tool_msgs) == 1
        assert "app/custom_runtime.py" in tool_msgs[0]["content"]
        assert "os.system(cmd)" in tool_msgs[0]["content"]
        verdict_args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.94,
            "falsification_summary": (
                "Confirmed via read_symbol_definition that shell_exec_tool calls os.system."
            ),
            "evidence": [
                {
                    "file_path": "app/routes.py",
                    "start_line": 5,
                    "end_line": 5,
                    "symbol_or_quote": "shell_exec_tool(user_cmd)",
                    "reason": "Route forwards untrusted input to wrapper.",
                },
                {
                    "file_path": "app/custom_runtime.py",
                    "start_line": 5,
                    "end_line": 5,
                    "symbol_or_quote": "os.system(cmd)",
                    "reason": "Wrapper executes command via os.system.",
                },
            ],
            "checklist": [
                {
                    "question": "Is run_action reachable from untrusted HTTP input?",
                    "file_path": "app/routes.py",
                    "line": 3,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": (
                "Replace os.system with subprocess.run(..., shell=False) and allowlist."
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
                                    "id": "call_verdict_2",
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
                "usage": {"prompt_tokens": 160, "completion_tokens": 95, "total_tokens": 255},
            },
        )

    out_agent = tmp_path / "out_agent"
    code_ag, _lines_ag, rep_ag = execute_audit(
        repo,
        output_dir=out_agent,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        cli_overrides={"audit_mode": "agent", "critic_max_steps": 5},
        transport=httpx.MockTransport(agent_handler),
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_yasa), str(out)],
        skip_binary_check=True,
    )
    assert code_ag == 0
    assert rep_ag is not None
    assert rep_ag.audit_mode == "agent"
    assert agent_turns == 2

    verdict = rep_ag.verdicts[0]
    assert verdict.status == "HIGH_CONFIDENCE"
    assert verdict.verification_status == "PASSED"
    assert verdict.hallucination_rejected is False
    assert len(verdict.investigation_trace) == 2
    assert verdict.investigation_trace[0].tool_name == "read_symbol_definition"
    assert verdict.investigation_trace[0].status_code == "OK"
    assert verdict.investigation_trace[1].tool_name == "submit_verdict"

    fid = verdict.finding_id
    run_dir_ag = out_agent / rep_ag.run_id
    advisory_file = run_dir_ag / "advisories" / f"{fid}.md"
    assert advisory_file.is_file()
    adv_text = advisory_file.read_text(encoding="utf-8")
    assert "app/custom_runtime.py" in adv_text
    assert "subprocess.run" in adv_text

    md_text = (run_dir_ag / "audit_report.md").read_text(encoding="utf-8")
    html_text = (run_dir_ag / "audit_report.html").read_text(encoding="utf-8")
    assert f"advisories/{fid}.md" in md_text
    assert f"advisories/{fid}.md" in html_text
    assert "read_symbol_definition" in md_text
    assert "read_symbol_definition" in html_text
    AuditReport.model_validate_json((run_dir_ag / "audit_report.json").read_text(encoding="utf-8"))
    assert compute_directory_fingerprint(repo) == before_fp


def test_incremental_agent_cache_survives_unrelated_rule_addition(tmp_path: Path) -> None:
    repo = _seed_custom_runtime_repo(tmp_path)
    sim_yasa = _make_sim_yasa(tmp_path, sink_rule="os.system")

    rule_v1 = tmp_path / "rules_v1.json"
    rule_v1.write_text(
        json.dumps(
            [
                {
                    "checkerIds": ["taint_flow_python_input"],
                    "sinks": {"TaintSink": [{"fsig": "os.system", "argPos": [0]}]},
                }
            ]
        ),
        encoding="utf-8",
    )
    rule_v2 = tmp_path / "rules_v2.json"
    rule_v2.write_text(
        json.dumps(
            [
                {
                    "checkerIds": ["taint_flow_python_input"],
                    "sinks": {
                        "TaintSink": [
                            {"fsig": "os.system", "argPos": [0]},
                            {"fsig": "subprocess.getoutput", "argPos": [0]},
                        ]
                    },
                }
            ]
        ),
        encoding="utf-8",
    )

    cfg = tmp_path / "cfg_cache.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "gpt-6.2-sol"}],
                "cache_path": str(tmp_path / "cache" / "inc.db"),
            }
        ),
        encoding="utf-8",
    )

    http_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        verdict_args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.9,
            "falsification_summary": "Direct route to shell wrapper.",
            "evidence": [
                {
                    "file_path": "app/routes.py",
                    "start_line": 5,
                    "end_line": 5,
                    "symbol_or_quote": "shell_exec_tool(user_cmd)",
                    "reason": "Direct unsanitized shell wrapper call.",
                }
            ],
            "checklist": [
                {
                    "question": "Is user_cmd attacker-controlled?",
                    "file_path": "app/routes.py",
                    "line": 3,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": "Avoid shell execution.",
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
                                    "id": "call_done",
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
                "usage": {"prompt_tokens": 80, "completion_tokens": 40, "total_tokens": 120},
            },
        )

    code1, _l1, rep1 = execute_audit(
        repo,
        output_dir=tmp_path / "out_r1",
        config_path=cfg,
        rule_paths=[rule_v1],
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(handler),
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_yasa), str(out)],
        skip_binary_check=True,
    )
    assert code1 == 0 and rep1 is not None
    assert http_calls == 1
    assert rep1.telemetry.cache_hits == 0
    assert rep1.telemetry.cache_misses == 1

    # Run 2 with rule_v2 (unrelated sink added): exact finding rule hash unchanged -> cache HIT!
    code2, _l2, rep2 = execute_audit(
        repo,
        output_dir=tmp_path / "out_r2",
        config_path=cfg,
        rule_paths=[rule_v2],
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(handler),
        command_builder=lambda _s, _r, out: [sys.executable, str(sim_yasa), str(out)],
        skip_binary_check=True,
    )
    assert code2 == 0 and rep2 is not None
    assert http_calls == 1  # Zero extra HTTP calls!
    assert rep2.telemetry.cache_hits == 1
    assert rep2.telemetry.cache_misses == 0
    assert rep2.rule_manifest.rule_bundle_hash != rep1.rule_manifest.rule_bundle_hash
    assert rep2.verdicts[0].verification_status == "PASSED"
    assert len(rep2.verdicts[0].investigation_trace) == 1
