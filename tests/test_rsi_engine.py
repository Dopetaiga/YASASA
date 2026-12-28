"""Tests for controlled RSI engine: accept/rollback rounds, dry-run zero-write, & abort safety."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import httpx
import yaml

from yasa_agent.eval.config import load_experiment_config
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import ArtifactPatch
from yasa_agent.rsi.engine import run_controlled_evolution
from yasa_agent.rsi.patcher import ArtifactsSnapshot, snapshot_mutable_artifacts

REPO_ROOT = Path(__file__).resolve().parent.parent


def _copy_work_repo(tmp_path: Path) -> Path:
    work = tmp_path / "work_repo"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")
    return work


def _meta_snapshot(work: Path) -> dict[str, tuple[int, int, int, bytes]]:
    out: dict[str, tuple[int, int, int, bytes]] = {}
    for sub in ("rules", "playbooks"):
        for p in sorted((work / "artifacts" / sub).iterdir()):
            if p.is_file():
                st = os.lstat(p)
                out[f"{sub}/{p.name}"] = (st.st_ino, st.st_mtime_ns, st.st_mode, p.read_bytes())
    return out


def _make_manifest(tmp_path: Path) -> Path:
    # 2 train cases (t1: os.system, t2: shell_exec_tool) + 1 holdout (h1: shell_exec_tool)
    cases = [
        ("t1", "train", "os.system(x)", "return 'safe'"),
        ("t2", "train", "shell_exec_tool(x)", "return 'safe'"),
        ("h1", "holdout", "shell_exec_tool(x)", "return 'safe'"),
    ]
    manifest_cases = []
    for cid, split, pre_call, post_call in cases:
        pre = tmp_path / "cases" / cid / "pre" / "app"
        post = tmp_path / "cases" / cid / "post" / "app"
        pre.mkdir(parents=True)
        post.mkdir(parents=True)
        (pre / "helper.py").write_text(
            f"def run(x):\n    # pre\n    return {pre_call}\n", encoding="utf-8"
        )
        (post / "helper.py").write_text(
            f"def run(x):\n    # post\n    {post_call}\n", encoding="utf-8"
        )
        manifest_cases.append(
            {
                "case_id": cid,
                "split": split,
                "cwe_tag": "CWE-78:CommandInjection",
                "source_kind": "local_dir",
                "pre_patch_ref": f"cases/{cid}/pre",
                "post_patch_ref": f"cases/{cid}/post",
                "target_file": "app/helper.py",
                "target_lines": [2, 4],
            }
        )
    mpath = tmp_path / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump({"dataset_name": "rsi_test", "line_tolerance": 5, "cases": manifest_cases}),
        encoding="utf-8",
    )
    return mpath


def _make_rule_driven_sim_yasa(tmp_path: Path) -> Path:
    script = tmp_path / "sim_rule_yasa.py"
    script.write_text(
        """
import json, pathlib, sys
src_dir = pathlib.Path(sys.argv[1])
rule_file = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
rules = json.loads(rule_file.read_text(encoding="utf-8"))
sinks = [item["fsig"] for item in rules[0].get("sinks", {}).get("FuncCallTaintSink", [])]
text = (src_dir / "app" / "helper.py").read_text(encoding="utf-8")
results = []
for sink in sinks:
    if f"{sink}(" in text or (sink == "overfit_fp_trigger" and "post" in text):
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
            "sinkInfo": {"sinkRule": sink, "sinkAttribute": ["CWE-78:CommandInjection"]},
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


def _mock_critic(req: httpx.Request) -> httpx.Response:
    prompt = json.loads(req.content)["messages"][0]["content"]
    quote = (
        "shell_exec_tool"
        if "shell_exec_tool" in prompt
        else ("os.system" if "os.system" in prompt else "safe")
    )
    payload = {
        "status": "HIGH_CONFIDENCE",
        "confidence": 0.92,
        "falsification_summary": "Direct sink invocation.",
        "evidence": [
            {
                "file_path": "app/helper.py",
                "start_line": 3,
                "end_line": 3,
                "symbol_or_quote": quote,
                "reason": "Sink line",
            }
        ],
        "checklist": [],
        "remediation_suggestion": "Use allowlist.",
    }
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 40, "completion_tokens": 20, "total_tokens": 60},
        },
    )


def test_dry_run_and_rollback_never_write_original_artifacts_inode_mtime(tmp_path: Path) -> None:
    work = _copy_work_repo(tmp_path)
    bench = load_benchmark_manifest(_make_manifest(tmp_path))
    sim = _make_rule_driven_sim_yasa(tmp_path)
    cfg = load_experiment_config(
        cli={
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "strong-mock"}],
            "proposer_mode": "deterministic",
            "cache_path": tmp_path / "cache" / "dry.db",
        }
    )
    before_meta = _meta_snapshot(work)

    rep_dry = run_controlled_evolution(
        bench,
        cfg,
        repo_root=work,
        max_rounds=1,
        dry_run=True,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_critic),
        skip_binary_check=True,
        command_builder=lambda s, r, out: [sys.executable, str(sim), str(s), str(r), str(out)],
    )
    assert rep_dry.run_status == "COMPLETED"
    assert rep_dry.stop_reason == "DRY_RUN_COMPLETE"
    assert rep_dry.rounds[0].decision == "ACCEPTED"
    assert rep_dry.rounds[0].committed is False
    # Zero write to original artifacts: identical inode, mtime, mode, content!
    assert _meta_snapshot(work) == before_meta


def test_round1_accept_round2_holdout_rollback_and_commit_abort(tmp_path: Path) -> None:
    work = _copy_work_repo(tmp_path)
    bench = load_benchmark_manifest(_make_manifest(tmp_path))
    sim = _make_rule_driven_sim_yasa(tmp_path)
    cfg = load_experiment_config(
        cli={
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "strong-mock"}],
            "cache_path": tmp_path / "cache" / "evo.db",
        }
    )

    step = 0

    def two_round_proposer(
        _bench: object,
        _attrs: object,
        snap: ArtifactsSnapshot,
        _tried: set[str],
    ) -> ArtifactPatch | None:
        nonlocal step
        step += 1
        target = "artifacts/rules/python_mvp_cwe.json"
        rules = json.loads(snap.files[target].raw_bytes.decode("utf-8"))
        if step == 1:
            rules[0]["sinks"]["FuncCallTaintSink"].append(
                {"fsig": "shell_exec_tool", "args": [0], "attribute": "CWE-78:CommandInjection"}
            )
            return ArtifactPatch(
                target_rel_path=target,
                patch_kind="rule_json",
                rationale="Add shell_exec_tool",
                new_content=json.dumps(rules, indent=2) + "\n",
                unified_diff="--- a\n+++ b\n+shell_exec_tool\n",
            )
        if step == 2:
            # Round 2 introduces post-patch FP -> holdout regression -> ROLLED_BACK!
            rules[0]["sinks"]["FuncCallTaintSink"].append(
                {"fsig": "overfit_fp_trigger", "args": [0], "attribute": "CWE-78:CommandInjection"}
            )
            return ArtifactPatch(
                target_rel_path=target,
                patch_kind="rule_json",
                rationale="Overfit rule",
                new_content=json.dumps(rules, indent=2) + "\n",
                unified_diff="--- a\n+++ b\n+overfit_fp_trigger\n",
            )
        return None

    rep = run_controlled_evolution(
        bench,
        cfg,
        repo_root=work,
        max_rounds=2,
        dry_run=False,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_critic),
        skip_binary_check=True,
        patch_proposer=two_round_proposer,
        command_builder=lambda s, r, out: [sys.executable, str(sim), str(s), str(r), str(out)],
    )
    assert rep.run_status == "COMPLETED"
    assert rep.initial_baseline is not None
    assert rep.final_baseline is not None
    assert rep.initial_baseline.train.f1 < rep.final_baseline.train.f1
    assert rep.initial_baseline.holdout.f1 < rep.final_baseline.holdout.f1
    assert len(rep.rounds) == 2
    assert rep.rounds[0].decision == "ACCEPTED" and rep.rounds[0].committed is True
    assert rep.rounds[1].decision == "ROLLED_BACK" and rep.rounds[1].committed is False
    # Round 2's rejected overfit rule NEVER touched disk
    live_text = (work / "artifacts" / "rules" / "python_mvp_cwe.json").read_text(encoding="utf-8")
    assert "shell_exec_tool" in live_text
    assert "overfit_fp_trigger" not in live_text

    # Test commit readback mismatch -> ABORTED_ERROR with committed=None and final_baseline=None
    work_abort = _copy_work_repo(tmp_path / "abort_case")
    snap_before = snapshot_mutable_artifacts(work_abort)
    assert snap_before.rule_bundle_hash
    rep_abort = run_controlled_evolution(
        bench,
        cfg,
        repo_root=work_abort,
        max_rounds=2,
        dry_run=False,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_critic),
        skip_binary_check=True,
        read_back_fn=lambda _p: b"tampered",
        command_builder=lambda s, r, out: [sys.executable, str(sim), str(s), str(r), str(out)],
    )
    assert rep_abort.run_status == "ABORTED_ERROR"
    assert rep_abort.stop_reason == "ABORTED_ERROR"
    assert len(rep_abort.rounds) == 1  # Stopped immediately; no round 2!
    assert rep_abort.rounds[0].committed is None
    assert rep_abort.rounds[0].after_rule_hash is None
    assert rep_abort.final_baseline is None
