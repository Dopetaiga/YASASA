"""Tests for 4-baseline evaluation, shared budget ledger, overrun cutoff, and usage_status."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx
import yaml

from yasa_agent.eval.baselines import run_benchmark_evaluation
from yasa_agent.eval.config import load_experiment_config
from yasa_agent.eval.dataset import load_benchmark_manifest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_mini_manifest(tmp_path: Path) -> Path:
    for case_id in ("t1", "h1"):
        pre = tmp_path / "cases" / case_id / "pre" / "app"
        post = tmp_path / "cases" / case_id / "post" / "app"
        pre.mkdir(parents=True)
        post.mkdir(parents=True)
        (pre / "helper.py").write_text(
            "import os\ndef run(host):\n    # pre\n    return os.system(host)\n",
            encoding="utf-8",
        )
        (post / "helper.py").write_text(
            "def run(host):\n    return 'safe'\n",
            encoding="utf-8",
        )
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "dataset_name": "mini_pairs",
                "line_tolerance": 5,
                "cases": [
                    {
                        "case_id": "t1",
                        "split": "train",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "cases/t1/pre",
                        "post_patch_ref": "cases/t1/post",
                        "target_file": "app/helper.py",
                        "target_lines": [3, 5],
                    },
                    {
                        "case_id": "h1",
                        "split": "holdout",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "cases/h1/pre",
                        "post_patch_ref": "cases/h1/post",
                        "target_file": "app/helper.py",
                        "target_lines": [3, 5],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return manifest


def _make_sim_yasa(tmp_path: Path) -> Path:
    script = tmp_path / "sim_yasa.py"
    script.write_text(
        """
import json, pathlib, sys
src_dir = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
text = (src_dir / "app" / "helper.py").read_text(encoding="utf-8")
results = []
if "os.system" in text:
    loc = {
        "physicalLocation": {
            "artifactLocation": {"uri": "file:///app/helper.py"},
            "region": {"startLine": 4, "endLine": 4, "snippet": {"text": "os.system(host)"}},
        }
    }
    hop = {"location": {"message": {"text": "Sink"}, **loc}}
    results.append({
        "ruleId": "CWE-78:CommandInjection",
        "entrypoint": {"filePath": "/app/helper.py", "functionName": "run", "attribute": "HTTP"},
        "sinkInfo": {"sinkRule": "os.system", "sinkAttribute": ["CWE-78:CommandInjection"]},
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


def test_four_baselines_shared_budget_and_usage_statuses(tmp_path: Path) -> None:
    manifest = load_benchmark_manifest(_make_mini_manifest(tmp_path))
    sim = _make_sim_yasa(tmp_path)
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "strong-mock"}],
                "eval_max_llm_calls": 20,
                "eval_max_total_tokens": 50_000,
                "cache_path": str(tmp_path / "cache" / "eval.db"),
            }
        ),
        encoding="utf-8",
    )
    exp_cfg = load_experiment_config(cfg_file)

    call_idx = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        call_idx += 1
        prompt = json.loads(req.content)["messages"][0]["content"]
        if "single-pass static review" in prompt.lower():
            vuln = "os.system" in prompt
            payload = {
                "vulnerable": vuln,
                "confidence": 0.9,
                "summary": "Found os.system" if vuln else "Safe",
                "line": 4 if vuln else 2,
                "symbol": "os.system" if vuln else "safe",
            }
            # Omit usage on first single_pass call to exercise "mixed" usage_status
            body: dict[str, object] = {
                "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}]
            }
            if call_idx > 1:
                body["usage"] = {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}
            return httpx.Response(200, json=body)

        critic_payload = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.95,
            "falsification_summary": "Direct os.system sink.",
            "evidence": [
                {
                    "file_path": "app/helper.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "os.system(host)",
                    "reason": "Direct shell sink",
                }
            ],
            "checklist": [],
            "remediation_suggestion": "Use subprocess list.",
        }
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": json.dumps(critic_payload)}, "finish_reason": "stop"}
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
            },
        )

    report = run_benchmark_evaluation(
        manifest,
        exp_cfg,
        baselines=("pure_yasa_default", "single_pass_llm", "yasa_agent_round_0"),
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(handler),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
        command_builder=lambda staging, _r, out: [sys.executable, str(sim), str(staging), str(out)],
    )

    assert report.run_status == "COMPLETED"
    assert len(report.baselines) == 3
    by_name = {b.baseline: b for b in report.baselines}
    assert by_name["pure_yasa_default"].usage_status == "none"
    assert by_name["pure_yasa_default"].overall.f1 == 1.0
    assert by_name["single_pass_llm"].usage_status == "mixed"
    assert by_name["single_pass_llm"].overall.f1 == 1.0
    assert by_name["yasa_agent_round_0"].usage_status == "actual"
    assert by_name["yasa_agent_round_0"].overall.f1 == 1.0
    assert report.usage_status == "mixed"
    assert report.total_llm_calls == call_idx


def test_zero_budget_forbids_http_and_overrun_settlement_stops_subsequent_calls(
    tmp_path: Path,
) -> None:
    manifest = load_benchmark_manifest(_make_mini_manifest(tmp_path))
    sim = _make_sim_yasa(tmp_path)

    # 1. Zero budget -> 0 HTTP requests!
    calls_zero = 0

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        nonlocal calls_zero
        calls_zero += 1
        return httpx.Response(500)

    cfg_zero = load_experiment_config(
        cli={
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "m"}],
            "eval_max_llm_calls": 0,
            "cache_path": tmp_path / "cache" / "zero.db",
        }
    )
    rep_zero = run_benchmark_evaluation(
        manifest,
        cfg_zero,
        baselines=("yasa_agent_round_0",),
        base_dir=REPO_ROOT,
        skip_prefilter=True,
        transport=httpx.MockTransport(fail_if_called),
        skip_binary_check=True,
        command_builder=lambda s, _r, out: [sys.executable, str(sim), str(s), str(out)],
    )
    assert calls_zero == 0
    assert rep_zero.run_status == "PARTIAL"
    assert rep_zero.baselines[0].overall.budget_skipped_count > 0

    # 2. Single-call overrun (< total budget) records warning and continues;
    #    cumulative overrun (> total budget) immediately trips breaker and stops subsequent calls!
    overrun_calls = 0

    def overrun_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal overrun_calls
        overrun_calls += 1
        payload = {
            "vulnerable": True,
            "confidence": 0.9,
            "summary": "Found",
            "line": 4,
            "symbol": "os.system",
        }
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
                # Exceeds single-call reservation (~200 tokens), stays under 100_000 total budget
                "usage": {"prompt_tokens": 5000, "completion_tokens": 5000, "total_tokens": 10000},
            },
        )

    cfg_within_total = load_experiment_config(
        cli={
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "m"}],
            "eval_max_llm_calls": 10,
            "eval_max_total_tokens": 100_000,
            "max_output_tokens": 128,
            "cache_path": tmp_path / "cache" / "overrun_within.db",
        }
    )
    rep_within = run_benchmark_evaluation(
        manifest,
        cfg_within_total,
        baselines=("single_pass_llm",),
        base_dir=REPO_ROOT,
        transport=httpx.MockTransport(overrun_handler),
        skip_binary_check=True,
    )
    assert overrun_calls == 4
    assert rep_within.run_status == "COMPLETED"
    assert any("exceeded reservation" in w for w in rep_within.warnings)

    # Now set total budget to 8_000 so first 10_000-token settlement exceeds total budget -> trips!
    overrun_calls = 0
    cfg_exceed_total = load_experiment_config(
        cli={
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "m"}],
            "eval_max_llm_calls": 10,
            "eval_max_total_tokens": 8_000,
            "max_output_tokens": 128,
            "cache_path": tmp_path / "cache" / "overrun_exceed.db",
        }
    )
    rep_exceed = run_benchmark_evaluation(
        manifest,
        cfg_exceed_total,
        baselines=("single_pass_llm",),
        base_dir=REPO_ROOT,
        transport=httpx.MockTransport(overrun_handler),
        skip_binary_check=True,
    )
    assert overrun_calls == 1
    assert rep_exceed.run_status == "PARTIAL"
    assert rep_exceed.baselines[0].overall.budget_skipped_count >= 1
    assert any("exceeded reservation" in w for w in rep_exceed.warnings)


def test_offline_mode_forbids_http_across_all_four_baselines_even_with_budget(
    tmp_path: Path,
) -> None:
    manifest = load_benchmark_manifest(_make_mini_manifest(tmp_path))
    sim = _make_sim_yasa(tmp_path)
    http_calls = 0

    def fail_transport(_req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(500)

    cfg = load_experiment_config(
        cli={
            "fast": [{"base_url": "http://127.0.0.1:3425/v1", "model": "fast-m"}],
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "strong-m"}],
            "eval_max_llm_calls": 50,
            "eval_max_total_tokens": 500_000,
            "cache_path": tmp_path / "cache" / "offline_all.db",
        }
    )
    report = run_benchmark_evaluation(
        manifest,
        cfg,
        baselines=(
            "pure_yasa_default",
            "single_pass_llm",
            "yasa_agent_round_0",
            "yasa_agent_round_n",
        ),
        base_dir=REPO_ROOT,
        offline=True,
        transport=httpx.MockTransport(fail_transport),
        skip_binary_check=True,
        command_builder=lambda s, _r, out: [sys.executable, str(sim), str(s), str(out)],
    )
    assert http_calls == 0
    by_name = {b.baseline: b for b in report.baselines}
    # single_pass_llm must cleanly mark BUDGET_SKIPPED (NOT eval_error / LLM_ERROR!)
    assert by_name["single_pass_llm"].overall.eval_error_count == 0
    assert by_name["single_pass_llm"].overall.budget_skipped_count == 4
