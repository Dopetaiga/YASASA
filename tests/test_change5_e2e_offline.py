"""Task 5.1 Required Gate: Offline E2E for Change 5 (Dual-Channel, AgentLoop, RSI Agent, Schema)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import httpx
import yaml

from yasa_agent.cli import execute_audit, execute_doctor
from yasa_agent.eval.config import load_experiment_config
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import (
    export_eval_report_v1_json_schema,
    export_evolution_report_json_schema,
)
from yasa_agent.models import export_audit_report_v11_json_schema
from yasa_agent.rsi.engine import run_controlled_evolution
from yasa_agent.runner.staging import compute_directory_fingerprint

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_frozen_schemas_byte_level_structure_unchanged_and_mixed_doctor_config(
    tmp_path: Path,
) -> None:
    # 1. Verify frozen AuditReport 1.1, EvalReport 1.0, EvolutionRunReport 1.0 schemas untouched
    schemas_dir = REPO_ROOT / "artifacts" / "schemas"
    assert export_audit_report_v11_json_schema() == json.loads(
        (schemas_dir / "audit_report_v1.1.schema.json").read_text(encoding="utf-8")
    )
    assert export_eval_report_v1_json_schema() == json.loads(
        (schemas_dir / "eval_report_v1.0.schema.json").read_text(encoding="utf-8")
    )
    assert export_evolution_report_json_schema() == json.loads(
        (schemas_dir / "evolution_report_v1.0.schema.json").read_text(encoding="utf-8")
    )

    # 2. Mixed YAML + YASA_AGENT_PROPOSER_MODE=agent loads cleanly via doctor/experiment loader
    mixed = tmp_path / "mixed.yaml"
    mixed.write_text(
        yaml.safe_dump(
            {
                "sink_fallback_mode": "auto",
                "max_fallback_candidates": 12,
                "eval_max_llm_calls": 40,
                "evolve_max_llm_calls": 50,
                "proposer_mode": "agent",
                "evolve_agent_max_steps": 5,
                "cache_path": str(tmp_path / "cache" / "mixed.db"),
            }
        ),
        encoding="utf-8",
    )
    exp = load_experiment_config(
        mixed,
        environ={
            "YASA_AGENT_PROPOSER_MODE": "deterministic",
            "YASA_AGENT_EVOLVE_AGENT_MAX_STEPS": "7",
            "YASA_AGENT_MAX_FALLBACK_CANDIDATES": "8",
        },
    )
    assert exp.proposer_mode == "deterministic"
    assert exp.evolve_agent_max_steps == 7
    assert exp.audit.sink_fallback_mode == "auto"
    assert exp.audit.max_fallback_candidates == 8

    # Ensure doctor --config succeeds without extra_forbidden on new experiment fields
    code, lines = execute_doctor(
        config_path=mixed,
        base_dir=REPO_ROOT,
        offline=True,
        cli_overrides={"language": "typescript"},
    )
    assert code in {0, 2}
    assert all("extra_forbidden" not in ln and "Invalid environment" not in ln for ln in lines)


def test_sharded_timeout_triggers_channel_b_jsts_reverse_trace_and_advisory(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "ts_host_timeout"
    (repo / "packages" / "host" / "src").mkdir(parents=True)
    (repo / "packages" / "cli" / "src").mkdir(parents=True)
    (repo / ".env").write_text("API_KEY=Short7x\nLONG_SECRET=LongSecretSentinel9999\n")

    (repo / "packages" / "host" / "src" / "exec.ts").write_text(
        "\n".join(
            [
                "import { exec } from 'node:child_process';",
                "export function runHostCmd(cmd: string) {",
                "  return exec('git ' + cmd);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "packages" / "host" / "src" / "server.ts").write_text(
        "\n".join(
            [
                "import { runHostCmd } from './exec';",
                "export function handleHttp(req: any) {",
                "  return runHostCmd(req.query.cmd);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "packages" / "cli" / "src" / "ok.ts").write_text(
        "export const version = '1.0.0';\n", encoding="utf-8"
    )
    before_fp = compute_directory_fingerprint(repo)

    # Simulated YASA: packages/host times out, packages/cli returns 0 findings
    sim = tmp_path / "sim_timeout.py"
    sim.write_text(
        "import json, pathlib, sys, time\n"
        "stage = pathlib.Path(sys.argv[1])\n"
        "out = pathlib.Path(sys.argv[2])\n"
        "if (stage / 'packages' / 'host').exists():\n"
        "    time.sleep(5)\n"
        "sarif = {'version': '2.1.0', 'runs': [{'results': []}]}\n"
        "(out / 'report.sarif').write_text(json.dumps(sarif))\n"
        "summary = {'filesScanned': 1, 'findingsCount': 0}\n"
        "(out / 'scan_summary.json').write_text(json.dumps(summary))\n",
        encoding="utf-8",
    )

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "yasa_timeout_seconds": 1,
                "sink_fallback_mode": "timeout_only",
                "strong": [
                    {
                        "base_url": "http://127.0.0.1:3425/v1",
                        "model": "mock-strong",
                        "api_key": "Short7x",
                    }
                ],
                "cache_path": str(tmp_path / "cache" / "fb.db"),
            }
        ),
        encoding="utf-8",
    )

    turn = 0
    http_bodies: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
        body = req.content.decode("utf-8")
        http_bodies.append(body)
        payload = json.loads(body)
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
                                        "id": "ref_host",
                                        "type": "function",
                                        "function": {
                                            "name": "find_references",
                                            "arguments": json.dumps({"symbol": "runHostCmd"}),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 90, "completion_tokens": 30, "total_tokens": 120},
                },
            )
        tool_msgs = "\n".join(m["content"] for m in payload["messages"] if m.get("role") == "tool")
        assert "packages/host/src/server.ts" in tool_msgs
        verdict_args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.95,
            "falsification_summary": (
                "Reverse trace via find_references confirmed handleHttp forwards req.query.cmd "
                "into runHostCmd -> child_process.exec without validation."
            ),
            "evidence": [
                {
                    "file_path": "packages/host/src/server.ts",
                    "start_line": 3,
                    "end_line": 3,
                    "symbol_or_quote": "runHostCmd(req.query.cmd)",
                    "reason": "HTTP handler passes untrusted query param to runHostCmd.",
                },
                {
                    "file_path": "packages/host/src/exec.ts",
                    "start_line": 3,
                    "end_line": 3,
                    "symbol_or_quote": "exec('git ' + cmd)",
                    "reason": "Unsanitized shell execution.",
                },
            ],
            "checklist": [
                {
                    "question": "Is handleHttp exposed to untrusted clients?",
                    "file_path": "packages/host/src/server.ts",
                    "line": 2,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": "Use execFile('git', [cmd], { shell: false }).",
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
                                    "id": "sub_1",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": json.dumps(verdict_args),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 140, "completion_tokens": 70, "total_tokens": 210},
            },
        )

    out_dir = tmp_path / "out_fb"
    code, lines, report = execute_audit(
        repo,
        output_dir=out_dir,
        config_path=cfg,
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        emit_advisories=True,
        shard_by_subdir=True,
        cli_overrides={"language": "typescript"},
        transport=httpx.MockTransport(handler),
        command_builder=lambda s, _r, o: [sys.executable, str(sim), str(s), str(o)],
        skip_binary_check=True,
    )

    assert code == 4  # PARTIAL due to packages/host shard timeout
    assert report is not None
    assert report.run_status == "PARTIAL"
    assert report.scan_diagnostics.timed_out is True
    assert len(report.findings) == 1
    assert report.findings[0].checker_id == "deterministic_sink_fallback"
    assert report.verdicts[0].status == "HIGH_CONFIDENCE"
    assert report.verdicts[0].verification_status == "PASSED"

    adv_path = out_dir / report.run_id / "advisories" / f"{report.verdicts[0].finding_id}.md"
    assert adv_path.is_file()
    adv_text = adv_path.read_text(encoding="utf-8")
    assert "deterministic sink localization + bounded reverse-trace verification" in adv_text

    # Redaction v3: BOTH short (Short7x) and long credentials absent everywhere
    for secret in ("Short7x", "LongSecretSentinel9999"):
        for blob in (
            "\n".join(lines),
            *http_bodies,
            *(p.read_text(encoding="utf-8") for p in out_dir.rglob("*") if p.is_file()),
        ):
            assert secret not in blob

    assert compute_directory_fingerprint(repo) == before_fp


def test_agentic_rsi_evolution_end_to_end_infers_args1_and_passes_gatekeeper(
    tmp_path: Path,
) -> None:
    work = tmp_path / "work"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")

    cases_spec = [
        ("t1", "train", "return run_task(ctx, cmd)", "return 'safe'"),
        ("h1", "holdout", "return run_task(ctx, cmd)", "return 'safe'"),
    ]
    manifest_cases = []
    for cid, split, pre_line, post_line in cases_spec:
        pre = tmp_path / "ds" / cid / "pre" / "app"
        post = tmp_path / "ds" / cid / "post" / "app"
        pre.mkdir(parents=True)
        post.mkdir(parents=True)
        (pre / "mod.py").write_text(f"def entry(ctx, cmd):\n    {pre_line}\n", encoding="utf-8")
        (post / "mod.py").write_text(f"def entry(ctx, cmd):\n    {post_line}\n", encoding="utf-8")
        manifest_cases.append(
            {
                "case_id": cid,
                "split": split,
                "cwe_tag": "CWE-78:CommandInjection",
                "source_kind": "local_dir",
                "pre_patch_ref": f"ds/{cid}/pre",
                "post_patch_ref": f"ds/{cid}/post",
                "target_file": "app/mod.py",
                "target_lines": [1, 2],
            }
        )
    mpath = tmp_path / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump({"dataset_name": "c5_evo", "line_tolerance": 5, "cases": manifest_cases}),
        encoding="utf-8",
    )
    bench = load_benchmark_manifest(mpath)

    # Rule-driven sim YASA that ONLY fires when run_task is modeled with args=[1]!
    sim = tmp_path / "sim_args1.py"
    sim.write_text(
        "import json, pathlib, sys\n"
        "src = pathlib.Path(sys.argv[1])\n"
        "rule = pathlib.Path(sys.argv[2])\n"
        "out = pathlib.Path(sys.argv[3])\n"
        "rules = json.loads(rule.read_text(encoding='utf-8'))\n"
        "sinks = rules[0].get('sinks', {}).get('FuncCallTaintSink', [])\n"
        "has_args1 = any(s.get('fsig') == 'run_task' and s.get('args') == [1] for s in sinks)\n"
        "text = (src / 'app' / 'mod.py').read_text(encoding='utf-8')\n"
        "results = []\n"
        "if has_args1 and 'run_task(' in text:\n"
        "    line2 = text.splitlines()[1]\n"
        "    reg = {'startLine': 2, 'endLine': 2, 'snippet': {'text': line2}}\n"
        "    art = {'uri': 'file:///app/mod.py'}\n"
        "    loc = {'physicalLocation': {'artifactLocation': art, 'region': reg}}\n"
        "    hop = {'location': {'message': {'text': 'Sink'}, **loc}}\n"
        "    ep = {'filePath': '/app/mod.py', 'functionName': 'entry', 'attribute': 'HTTP'}\n"
        "    si = {'sinkRule': 'run_task', 'sinkAttribute': ['CWE-78:CommandInjection']}\n"
        "    results.append({\n"
        "        'ruleId': 'CWE-78:CommandInjection',\n"
        "        'entrypoint': ep,\n"
        "        'sinkInfo': si,\n"
        "        'locations': [loc],\n"
        "        'codeFlows': [{'threadFlows': [{'locations': [hop]}]}],\n"
        "    })\n"
        "sarif = {'version': '2.1.0', 'runs': [{'results': results}]}\n"
        "(out / 'report.sarif').write_text(json.dumps(sarif))\n"
        "summary = {'fileCount': 1, 'findingCount': len(results)}\n"
        "(out / 'scan_summary.json').write_text(json.dumps(summary))\n",
        encoding="utf-8",
    )

    def dual_persona_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        tools = [t["function"]["name"] for t in payload.get("tools", [])]
        if "submit_patch_proposal" in tools:
            proposal_args = {
                "patch_kind": "rule_json",
                "target_rel_path": "artifacts/rules/python_mvp_cwe.json",
                "operation": "add_sink",
                "fsig": "run_task",
                "args": [1],
                "attribute": "CWE-78:CommandInjection",
                "rationale": "cmd is second arg (index 1)",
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
                                        "id": "evo_p1",
                                        "type": "function",
                                        "function": {
                                            "name": "submit_patch_proposal",
                                            "arguments": json.dumps(proposal_args),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140},
                },
            )
        verdict = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.95,
            "falsification_summary": "Confirmed run_task(ctx, cmd) command injection.",
            "evidence": [
                {
                    "file_path": "app/mod.py",
                    "start_line": 2,
                    "end_line": 2,
                    "symbol_or_quote": "run_task(ctx, cmd)",
                    "reason": "Untrusted cmd passed as arg 1.",
                }
            ],
            "checklist": [
                {
                    "question": "Is entry reachable externally?",
                    "file_path": "app/mod.py",
                    "line": 1,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": "Validate cmd against a strict allowlist.",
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
                                    "id": "v1",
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
                "usage": {"prompt_tokens": 90, "completion_tokens": 50, "total_tokens": 140},
            },
        )

    exp_cfg = load_experiment_config(
        cli={
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
            "proposer_mode": "agent",
            "evolve_max_llm_calls": 50,
            "cache_path": tmp_path / "cache" / "evo_agent.db",
        }
    )
    rep = run_controlled_evolution(
        bench,
        exp_cfg,
        repo_root=work,
        max_rounds=1,
        dry_run=False,
        skip_prefilter=True,
        transport=httpx.MockTransport(dual_persona_handler),
        skip_binary_check=True,
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert rep.run_status == "COMPLETED"
    assert rep.rounds[0].decision == "ACCEPTED"
    assert rep.rounds[0].committed is True
    assert rep.initial_baseline is not None and rep.final_baseline is not None
    assert rep.final_baseline.train.f1 > rep.initial_baseline.train.f1
    assert rep.final_baseline.holdout.f1 > rep.initial_baseline.holdout.f1
