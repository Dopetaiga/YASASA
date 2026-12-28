"""Unit tests for BoundedEvolutionAgent structured patch proposals and guardrails."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import httpx
import yaml

from yasa_agent.config import Endpoint, Settings
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import FailureAttribution
from yasa_agent.gateway import TieredModelGateway
from yasa_agent.languages import JAVASCRIPT_PROFILE, PYTHON_PROFILE
from yasa_agent.rsi.agent_patcher import BoundedEvolutionAgent
from yasa_agent.rsi.patcher import snapshot_mutable_artifacts

REPO_ROOT = Path(__file__).resolve().parent.parent


def _copy_work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")
    return work


def _make_manifest(tmp_path: Path, *, js: bool = False) -> Path:
    pre = tmp_path / "pre" / "app"
    post = tmp_path / "post" / "app"
    pre.mkdir(parents=True)
    post.mkdir(parents=True)
    if js:
        fname = "app/helper.ts"
        (pre / "helper.ts").write_text(
            "export function handle(ctx: any, cmd: string) {\n  return runTask(ctx, cmd);\n}\n",
            encoding="utf-8",
        )
        (post / "helper.ts").write_text(
            "export function handle(ctx: any, cmd: string) {\n  return 'safe';\n}\n",
            encoding="utf-8",
        )
    else:
        fname = "app/helper.py"
        (pre / "helper.py").write_text(
            "def handle(ctx, user_cmd):\n    return run_task(ctx, user_cmd)\n",
            encoding="utf-8",
        )
        (post / "helper.py").write_text(
            "def handle(ctx, user_cmd):\n    return 'safe'\n",
            encoding="utf-8",
        )
    hold_pre = tmp_path / "hold_pre" / "app"
    hold_post = tmp_path / "hold_post" / "app"
    hold_pre.mkdir(parents=True)
    hold_post.mkdir(parents=True)
    if js:
        (hold_pre / "helper.ts").write_text("export const h = 1;\n", encoding="utf-8")
        (hold_post / "helper.ts").write_text("export const h = 2;\n", encoding="utf-8")
    else:
        (hold_pre / "helper.py").write_text("h = 1\n", encoding="utf-8")
        (hold_post / "helper.py").write_text("h = 2\n", encoding="utf-8")

    mpath = tmp_path / "manifest.yaml"
    mpath.write_text(
        yaml.safe_dump(
            {
                "dataset_name": "agent_patch_test",
                "cases": [
                    {
                        "case_id": "t1",
                        "split": "train",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "pre",
                        "post_patch_ref": "post",
                        "target_file": fname,
                        "target_lines": [1, 2],
                    },
                    {
                        "case_id": "h1",
                        "split": "holdout",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": "hold_pre",
                        "post_patch_ref": "hold_post",
                        "target_file": fname,
                        "target_lines": [1, 1],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    return mpath


def test_evolution_agent_infers_nonzero_args_and_synthesizes_patch(tmp_path: Path) -> None:
    work = _copy_work(tmp_path)
    bench = load_benchmark_manifest(_make_manifest(tmp_path))
    snap = snapshot_mutable_artifacts(work)

    turn = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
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
                                        "id": "r1",
                                        "type": "function",
                                        "function": {
                                            "name": "read_train_case_file",
                                            "arguments": json.dumps(
                                                {
                                                    "case_id": "t1",
                                                    "version": "pre",
                                                    "file_path": "app/helper.py",
                                                    "start_line": 1,
                                                    "end_line": 10,
                                                }
                                            ),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 30, "total_tokens": 130},
                },
            )
        patch_args = {
            "patch_kind": "rule_json",
            "target_rel_path": "artifacts/rules/python_mvp_cwe.json",
            "operation": "add_sink",
            "fsig": "run_task",
            "args": [1],
            "attribute": "CWE-78:CommandInjection",
            "rationale": "Second arg user_cmd flows into run_task.",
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
                                    "id": "p1",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_patch_proposal",
                                        "arguments": json.dumps(patch_args),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 140, "completion_tokens": 45, "total_tokens": 185},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "cache.db",
    )
    attrs = [
        FailureAttribution(
            case_id="t1",
            failure_type="FN",
            category="MISSING_SOURCE_SINK",
            confidence=0.9,
            summary="Missing run_task sink",
            suggested_target_artifact="artifacts/rules/python_mvp_cwe.json",
            suggested_symbol_or_hint="run_task",
            deterministic=True,
        )
    ]
    attempted: set[str] = set()
    with TieredModelGateway(settings, transport=httpx.MockTransport(handler)) as gw:
        out = BoundedEvolutionAgent(gw, max_steps=4).propose(
            bench, attrs, snap, attempted, repo_root=work, profile=PYTHON_PROFILE
        )

    assert out.status == "PROPOSED"
    assert out.patch is not None
    assert out.patch.target_rel_path == "artifacts/rules/python_mvp_cwe.json"
    parsed = json.loads(out.patch.new_content)
    sinks = parsed[0]["sinks"]["FuncCallTaintSink"]
    added = [s for s in sinks if s["fsig"] == "run_task"]
    assert added == [{"fsig": "run_task", "args": [1], "attribute": "CWE-78:CommandInjection"}]
    assert '"fsig": "run_task"' in out.patch.unified_diff


def test_evolution_agent_rejects_src_escape_and_credential_patch_without_fallback(
    tmp_path: Path,
) -> None:
    work = _copy_work(tmp_path)
    bench = load_benchmark_manifest(_make_manifest(tmp_path, js=True))
    snap = snapshot_mutable_artifacts(work)

    def bad_handler(_req: httpx.Request) -> httpx.Response:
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
                                    "id": "bad1",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_patch_proposal",
                                        "arguments": json.dumps(
                                            {
                                                "patch_kind": "rule_json",
                                                "target_rel_path": "src/yasa_agent/cli.py",
                                                "operation": "add_sink",
                                                "fsig": "runTask",
                                                "args": [1],
                                                "attribute": "CWE-78:CommandInjection",
                                                "rationale": "Illegal core edit",
                                            }
                                        ),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 80, "completion_tokens": 30, "total_tokens": 110},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "cache2.db",
    )
    attrs = [
        FailureAttribution(
            case_id="t1",
            failure_type="FN",
            category="MISSING_SOURCE_SINK",
            confidence=0.9,
            summary="Missing runTask sink",
            suggested_target_artifact="artifacts/rules/js_ts_mvp_cwe.json",
            suggested_symbol_or_hint="runTask",
            deterministic=True,
        )
    ]
    with TieredModelGateway(settings, transport=httpx.MockTransport(bad_handler)) as gw:
        out = BoundedEvolutionAgent(gw, max_steps=2).propose(
            bench, attrs, snap, set(), repo_root=work, profile=JAVASCRIPT_PROFILE
        )

    assert out.status == "REJECTED_PRECHECK"
    assert out.patch is None
