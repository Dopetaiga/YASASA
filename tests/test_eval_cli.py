"""Tests for yasa-agent eval/evolve CLI, exit codes 0/1/2/3/4/5, and zero-write dry_run."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import httpx
import yaml
from typer.testing import CliRunner

from yasa_agent.cli import app, execute_eval, execute_evolve
from yasa_agent.eval.models import EvalReport, EvolutionRunReport

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = CliRunner()


def _copy_work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")
    return work


def _make_manifest(tmp_path: Path) -> Path:
    cases = []
    for cid, split, call in (
        ("t1", "train", "shell_exec_tool(x)"),
        ("h1", "holdout", "shell_exec_tool(x)"),
    ):
        pre = tmp_path / "ds" / cid / "pre" / "app"
        post = tmp_path / "ds" / cid / "post" / "app"
        pre.mkdir(parents=True)
        post.mkdir(parents=True)
        (pre / "helper.py").write_text(
            f"def run(x):\n    # pre\n    return {call}\n", encoding="utf-8"
        )
        (post / "helper.py").write_text("def run(x):\n    return 'safe'\n", encoding="utf-8")
        cases.append(
            {
                "case_id": cid,
                "split": split,
                "cwe_tag": "CWE-78:CommandInjection",
                "source_kind": "local_dir",
                "pre_patch_ref": f"{cid}/pre",
                "post_patch_ref": f"{cid}/post",
                "target_file": "app/helper.py",
                "target_lines": [2, 4],
            }
        )
    mpath = tmp_path / "ds" / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump({"dataset_name": "cli_ds", "line_tolerance": 5, "cases": cases}),
        encoding="utf-8",
    )
    return mpath


def _make_sim_yasa(tmp_path: Path) -> Path:
    script = tmp_path / "sim_cli_yasa.py"
    script.write_text(
        """
import json, pathlib, sys
src_dir = pathlib.Path(sys.argv[1])
rule_file = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
rules = json.loads(rule_file.read_text(encoding="utf-8"))
sinks = [i["fsig"] for i in rules[0].get("sinks", {}).get("FuncCallTaintSink", [])]
text = (src_dir / "app" / "helper.py").read_text(encoding="utf-8")
results = []
for s in sinks:
    if f"{s}(" in text:
        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": "file:///app/helper.py"},
                "region": {"startLine": 3, "endLine": 3, "snippet": {"text": text.splitlines()[2]}},
            }
        }
        hop = {"location": {"message": {"text": "Sink"}, **loc}}
        ep = {"filePath": "/app/helper.py", "functionName": "run", "attribute": "HTTP"}
        results.append({
            "ruleId": "CWE-78:CommandInjection",
            "entrypoint": ep,
            "sinkInfo": {"sinkRule": s, "sinkAttribute": ["CWE-78:CommandInjection"]},
            "locations": [loc],
            "codeFlows": [{"threadFlows": [{"locations": [hop]}]}],
        })
sarif = {"version": "2.1.0", "runs": [{"results": results}]}
summary = {"fileCount": 1, "findingCount": len(results)}
(out_dir / "report.sarif").write_text(json.dumps(sarif))
(out_dir / "scan_summary.json").write_text(json.dumps(summary))
""",
        encoding="utf-8",
    )
    return script


def _mock_critic(_req: httpx.Request) -> httpx.Response:
    payload = {
        "status": "HIGH_CONFIDENCE",
        "confidence": 0.9,
        "falsification_summary": "Direct sink.",
        "evidence": [
            {
                "file_path": "app/helper.py",
                "start_line": 3,
                "end_line": 3,
                "symbol_or_quote": "shell_exec_tool",
                "reason": "Sink",
            }
        ],
        "checklist": [],
        "remediation_suggestion": "Validate input.",
    }
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 30, "completion_tokens": 20, "total_tokens": 50},
        },
    )


def test_eval_cli_outputs_exit_codes_0_2_4_5_and_redaction(
    tmp_path: Path, monkeypatch: object
) -> None:
    work = _copy_work(tmp_path)
    ds = _make_manifest(tmp_path)
    sim = _make_sim_yasa(tmp_path)
    secret = "sk-eval-cli-secret-7777"
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [
                    {
                        "base_url": "http://127.0.0.1:3425/v1",
                        "model": "m",
                        "api_key": secret,
                    }
                ],
                "cache_path": str(tmp_path / "cache" / "cli.db"),
            }
        ),
        encoding="utf-8",
    )
    caller_cwd = tmp_path / "caller"
    caller_cwd.mkdir()
    monkeypatch.chdir(caller_cwd)  # type: ignore[attr-defined]

    # Exit 0: COMPLETED + <out>/<run_id>/eval_report.{json,md,html} + no secret + no logs/
    out0 = tmp_path / "eval_out"
    code0, lines0, rep0 = execute_eval(
        ds,
        output_dir=out0,
        config_path=cfg,
        baselines=("pure_yasa_default",),
        base_dir=work,
        skip_binary_check=True,
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert code0 == 0
    assert rep0 is not None
    run_dir = out0 / rep0.run_id
    assert (run_dir / "eval_report.json").is_file()
    assert (run_dir / "eval_report.md").is_file()
    assert (run_dir / "eval_report.html").is_file()
    EvalReport.model_validate_json((run_dir / "eval_report.json").read_text(encoding="utf-8"))
    assert secret not in "\n".join(lines0)
    assert not (caller_cwd / "logs").exists()

    # Exit 2: invalid baseline name via Typer CLI
    res2 = CLI.invoke(app, ["eval", "--dataset", str(ds), "--baseline", "unknown_base"])
    assert res2.exit_code == 2

    # Exit 4: PARTIAL when engine returns error on samples
    fail_sim = tmp_path / "fail_sim.py"
    fail_sim.write_text("import sys; sys.exit(2)\n", encoding="utf-8")
    code4, _lines4, rep4 = execute_eval(
        ds,
        output_dir=tmp_path / "eval_out_4",
        config_path=cfg,
        baselines=("pure_yasa_default",),
        base_dir=work,
        skip_binary_check=True,
        command_builder=lambda _s, _r, _o: [sys.executable, str(fail_sim)],
    )
    assert code4 == 4 and rep4 is not None and rep4.run_status == "PARTIAL"

    # Exit 5: write error overrides run exit code (4 -> 5) and preserves original_status=PARTIAL!
    blocked = tmp_path / "blocked_file"
    blocked.write_text("occupied", encoding="utf-8")
    code5, lines5, _ = execute_eval(
        ds,
        output_dir=blocked,
        config_path=cfg,
        baselines=("pure_yasa_default",),
        base_dir=work,
        skip_binary_check=True,
        command_builder=lambda _s, _r, _o: [sys.executable, str(fail_sim)],
    )
    assert code5 == 5
    assert any("original_status=PARTIAL" in line for line in lines5)


def test_evolve_cli_dry_run_zero_write_and_internal_error_exit_1(tmp_path: Path) -> None:
    work = _copy_work(tmp_path)
    ds = _make_manifest(tmp_path)
    sim = _make_sim_yasa(tmp_path)
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "m"}],
                "cache_path": str(tmp_path / "cache" / "evo.db"),
            }
        ),
        encoding="utf-8",
    )

    rule_path = work / "artifacts" / "rules" / "python_mvp_cwe.json"
    before_stat = os.lstat(rule_path)
    before_bytes = rule_path.read_bytes()

    out_evo = tmp_path / "evo_out"
    code, _lines, rep = execute_evolve(
        ds,
        output_dir=out_evo,
        config_path=cfg,
        max_rounds=1,
        dry_run=True,
        base_dir=work,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_critic),
        skip_binary_check=True,
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert code == 0
    assert rep is not None
    run_dir = out_evo / rep.run_id
    assert (run_dir / "evolution_report.json").is_file()
    assert (run_dir / "evolution_report.md").is_file()
    assert (run_dir / "evolution_report.html").is_file()
    assert (run_dir / "yasa_engine_leads.md").is_file()
    assert (run_dir / "round_1" / "round.json").is_file()
    assert (run_dir / "round_1" / "candidate.diff").is_file()
    EvolutionRunReport.model_validate_json(
        (run_dir / "evolution_report.json").read_text(encoding="utf-8")
    )
    # Zero write to original artifacts
    after_stat = os.lstat(rule_path)
    assert after_stat.st_ino == before_stat.st_ino
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns
    assert rule_path.read_bytes() == before_bytes

    # Exit 1: unexpected internal error inside proposer
    def explode(_b: object, _a: object, _s: object, _t: set[str]) -> None:
        raise RuntimeError("boom")

    code1, lines1, _ = execute_evolve(
        ds,
        output_dir=tmp_path / "evo_err",
        config_path=cfg,
        max_rounds=1,
        base_dir=work,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_critic),
        skip_binary_check=True,
        patch_proposer=explode,  # type: ignore[arg-type]
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert code1 == 1
    assert any("INTERNAL_ERROR" in line for line in lines1)
