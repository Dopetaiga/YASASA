"""Task 6.2 Mandatory Gate: Real WSL2 yasa 0.2.30-inner-dev multi-language benchmark & RSI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from yasa_agent.config import Endpoint, Settings
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import FailureAttribution
from yasa_agent.gateway import TieredModelGateway
from yasa_agent.languages import JAVASCRIPT_PROFILE, PYTHON_PROFILE
from yasa_agent.rsi.agent_patcher import BoundedEvolutionAgent
from yasa_agent.rsi.patcher import (
    apply_and_precheck_candidate,
    create_candidate_workspace,
    snapshot_mutable_artifacts,
)
from yasa_agent.runner import YasaPythonRunner

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_ROOT = REPO_ROOT / "benchmarks" / "real_cve_pairs_v1"


def _has_real_yasa() -> bool:
    s = Settings()
    return s.yasa_path.is_file() and s.uast4py_path.is_file()


def _tool_reply(tool_calls: list[dict[str, Any]]) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": tool_calls,
                    }
                }
            ],
            "usage": {"prompt_tokens": 90, "completion_tokens": 35, "total_tokens": 125},
        },
    )


def test_wsl_real_yasa_multilang_benchmark_channel_a_and_zero_hangs() -> None:
    if not _has_real_yasa():
        pytest.skip("Real WSL2 yasa binary / uast4py not present")

    runner = YasaPythonRunner(Settings(yasa_timeout_seconds=25))
    loaded = load_benchmark_manifest(BENCH_ROOT / "manifest.yaml")
    by_id = {c.case_id: c for c in loaded.manifest.cases}

    # Verify representative Python & JS/TS cases across CWE-78/22/918/94 run cleanly with 0 hangs
    expected_hits = [
        ("py_flask_cmd_archive", "python", "CWE-78:CommandInjection", "app/runner.py"),
        ("py_flask_custom_sanitized_path", "python", "CWE-22:PathTraversal", "app/storage.py"),
        ("py_flask_ssrf_webhook", "python", "CWE-918:SSRF", "app/http_client.py"),
        ("js_express_exec_convert", "javascript", "CWE-78:CommandInjection", "src/runner.js"),
        ("ts_express_path_download", "typescript", "CWE-22:PathTraversal", "src/storage.ts"),
        ("js_express_eval_expr", "javascript", "CWE-94:CodeInjection", "src/evaluator.js"),
    ]
    for cid, lang, expected_cwe, expected_file in expected_hits:
        case = by_id[cid]
        profile = PYTHON_PROFILE if lang == "python" else JAVASCRIPT_PROFILE
        rule_file = (
            REPO_ROOT / "artifacts" / "rules" / "python_mvp_cwe.json"
            if lang == "python"
            else REPO_ROOT / "artifacts" / "rules" / "js_ts_mvp_cwe.json"
        )
        res_pre = runner.run_scan(
            BENCH_ROOT / case.pre_patch_ref,
            rule_paths=[rule_file],
            profile=profile,
        )
        assert res_pre.diagnostics.run_status == "COMPLETED", f"{cid} pre failed"
        assert res_pre.diagnostics.timed_out is False
        assert any(
            f.cwe_tag == expected_cwe and f.sink_file == expected_file for f in res_pre.findings
        ), f"Expected {expected_cwe} in {expected_file} for {cid}, got {res_pre.findings}"

        res_post = runner.run_scan(
            BENCH_ROOT / case.post_patch_ref,
            rule_paths=[rule_file],
            profile=profile,
        )
        assert res_post.diagnostics.run_status == "COMPLETED", f"{cid} post failed"
        assert res_post.diagnostics.timed_out is False


def test_wsl_real_yasa_bilingual_agentic_rsi_with_search_train_case_code(tmp_path: Path) -> None:
    if not _has_real_yasa():
        pytest.skip("Real WSL2 yasa binary / uast4py not present")

    loaded = load_benchmark_manifest(BENCH_ROOT / "manifest.yaml")
    by_id = {c.case_id: c for c in loaded.manifest.cases}
    snap = snapshot_mutable_artifacts(REPO_ROOT)
    runner = YasaPythonRunner(Settings(yasa_timeout_seconds=25))

    scenarios = [
        (
            "py_flask_custom_exec_arg1",
            "py_fastapi_custom_exec_holdout",
            PYTHON_PROFILE,
            "artifacts/rules/python_mvp_cwe.json",
            "exec_engine.run_job(",
            "exec_engine.run_job",
            "app/service.py",
        ),
        (
            "ts_express_custom_shell_arg1",
            "ts_express_custom_shell_holdout",
            JAVASCRIPT_PROFILE,
            "artifacts/rules/js_ts_mvp_cwe.json",
            "shellBridge.invoke(",
            "shellBridge.invoke",
            "src/service.ts",
        ),
    ]

    for train_id, holdout_id, profile, target_rule, search_q, fsig, expected_file in scenarios:
        turn = 0

        def make_handler(cid: str, q: str, rule_path: str, sink_fsig: str):
            def _handler(req: httpx.Request) -> httpx.Response:
                nonlocal turn
                turn += 1
                if turn == 1:
                    return _tool_reply(
                        [
                            {
                                "id": "t1",
                                "type": "function",
                                "function": {
                                    "name": "search_train_case_code",
                                    "arguments": json.dumps(
                                        {"case_id": cid, "version": "pre", "query": q}
                                    ),
                                },
                            }
                        ]
                    )
                return _tool_reply(
                    [
                        {
                            "id": "t2",
                            "type": "function",
                            "function": {
                                "name": "submit_patch_proposal",
                                "arguments": json.dumps(
                                    {
                                        "patch_kind": "rule_json",
                                        "target_rel_path": rule_path,
                                        "operation": "add_sink",
                                        "rationale": f"Model {sink_fsig} at args[1]",
                                        "fsig": sink_fsig,
                                        "args": [1],
                                        "attribute": "CWE-78:CommandInjection",
                                    }
                                ),
                            },
                        }
                    ]
                )

            return _handler

        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
            cache_path=tmp_path / f"cache_{train_id}.db",
        )
        attr = FailureAttribution(
            case_id=train_id,
            failure_type="FN",
            category="MISSING_SOURCE_SINK",
            confidence=0.9,
            summary=f"Unmodeled sink {fsig} in {train_id}",
            suggested_target_artifact=target_rule,
            suggested_symbol_or_hint=fsig,
            deterministic=True,
        )
        with TieredModelGateway(
            settings,
            transport=httpx.MockTransport(make_handler(train_id, search_q, target_rule, fsig)),
            sleep=lambda _: None,
        ) as gw:
            agent = BoundedEvolutionAgent(gw, max_steps=4, max_readonly_calls_per_turn=8)
            outcome = agent.propose(
                loaded,
                [attr],
                snap,
                set(),
                repo_root=REPO_ROOT,
                profile=profile,
            )

        assert outcome.status == "PROPOSED" and outcome.patch is not None
        assert any(s.tool_name == "search_train_case_code" and s.ok for s in outcome.trace)

        # Apply patch ONLY in isolated /tmp candidate workspace and verify REAL YASA lift on
        # BOTH Train and Holdout pre (HIT) & post (CLEAN)!
        with create_candidate_workspace(snap) as ws:
            ok, reason, _, _ = apply_and_precheck_candidate(ws, outcome.patch, repo_root=REPO_ROOT)
            assert ok, f"Precheck failed for {train_id}: {reason}"
            patched_rule = ws.temp_root / target_rule
            for verify_cid in (train_id, holdout_id):
                c = by_id[verify_cid]
                pre_scan = runner.run_scan(
                    BENCH_ROOT / c.pre_patch_ref,
                    rule_paths=[patched_rule],
                    profile=profile,
                )
                post_scan = runner.run_scan(
                    BENCH_ROOT / c.post_patch_ref,
                    rule_paths=[patched_rule],
                    profile=profile,
                )
                assert any(
                    f.cwe_tag == "CWE-78:CommandInjection" and f.sink_file == expected_file
                    for f in pre_scan.findings
                ), f"Expected RSI rule lift on {verify_cid} pre, got {pre_scan.findings}"
                assert post_scan.findings == [], (
                    f"Expected 0 post-patch FPs on {verify_cid}, got {post_scan.findings}"
                )
