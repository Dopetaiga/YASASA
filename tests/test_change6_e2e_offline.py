"""Task 6.1 Mandatory Gate: Offline E2E for Change 6 (loop_v2, search_code, Locator, 6-way, CLI)."""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import BaseModel, ConfigDict
from typer.testing import CliRunner

from yasa_agent.agent import (
    AGENT_LOOP_VERSION,
    MAX_RAW_TOOL_CALLS_PER_TURN,
    AgentLoopConfig,
    AgentToolObservation,
    AgentTraceStep,
    BoundedAgentLoop,
)
from yasa_agent.cli import app, execute_audit, execute_eval, execute_package_disclosure
from yasa_agent.config import Endpoint, Settings
from yasa_agent.eval.config import load_experiment_config
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import (
    BaselineResult,
    CaseEvalOutcome,
    EvalReport,
    SplitMetrics,
    export_eval_report_v1_json_schema,
    export_evolution_report_json_schema,
)
from yasa_agent.eval.reporting import render_eval_html
from yasa_agent.eval.svg_charts import build_baseline_bar_chart
from yasa_agent.gateway import TieredModelGateway
from yasa_agent.models import (
    AuditReport,
    AuditReportV11,
    AuditVerdictV11,
    ChecklistItem,
    EvidenceCitation,
    NormalizedFinding,
    RunTelemetry,
    ScanDiagnostics,
    export_audit_report_v11_json_schema,
)
from yasa_agent.rsi.agent_patcher import TrainOnlyEvolutionSandbox
from yasa_agent.rsi.engine import run_controlled_evolution
from yasa_agent.rsi.patcher import snapshot_mutable_artifacts
from yasa_agent.runner import create_staging_view
from yasa_agent.tools import TOOL_IMPL_VERSION, StagingFileSandbox, ToolDispatcher

REPO_ROOT = Path(__file__).resolve().parent.parent

# Byte-level SHA-256 baseline for ALL 6 frozen schemas (MUST NEVER CHANGE!)
HISTORICAL_SCHEMA_SHA256 = {
    "audit_report_v1.0.schema.json": (
        "63fcf479fc55c628fe6f9d4c7c5c27213c76fc420122e88c3afa860edb01ae03"
    ),
    "audit_report_v1.1.schema.json": (
        "5d54f63c88016ed93f53284ad39a6bb63363fda50068583a3d6b59d17ff8112d"
    ),
    "audit_report_v1.2.schema.json": (
        "4625fc6bee2be33129c467b82fafb7dbf739a01c150f90600ffc77769539f652"
    ),
    "eval_report_v1.0.schema.json": (
        "0d071d6299a754497b97ca331db2c72421ca3e3fed8bfea6b483ec68737a403e"
    ),
    "eval_report_v1.1.schema.json": (
        "f4e8a2185443b996f99cec7d84462b400b8c00df510ced1b02c692af2407c0cf"
    ),
    "evolution_report_v1.0.schema.json": (
        "5afceb0aebe1e86eb6298ae4513b6560c8eb8aef062d4143bfafda7a6569349e"
    ),
}


def test_historical_frozen_schemas_byte_sha256_unchanged() -> None:
    schemas_dir = REPO_ROOT / "artifacts" / "schemas"
    for filename, expected_sha in HISTORICAL_SCHEMA_SHA256.items():
        actual_sha = hashlib.sha256((schemas_dir / filename).read_bytes()).hexdigest()
        assert actual_sha == expected_sha, f"Historical frozen schema drifted: {filename}"

    assert export_audit_report_v11_json_schema() == json.loads(
        (schemas_dir / "audit_report_v1.1.schema.json").read_text(encoding="utf-8")
    )
    assert export_eval_report_v1_json_schema() == json.loads(
        (schemas_dir / "eval_report_v1.0.schema.json").read_text(encoding="utf-8")
    )
    assert export_evolution_report_json_schema() == json.loads(
        (schemas_dir / "evolution_report_v1.0.schema.json").read_text(encoding="utf-8")
    )
    # Also verify newly frozen AuditReport 1.2 and EvalReport 1.1 schemas match exports!
    from yasa_agent.eval.models import export_eval_report_json_schema
    from yasa_agent.models import export_audit_report_json_schema

    assert export_audit_report_json_schema() == json.loads(
        (schemas_dir / "audit_report_v1.2.schema.json").read_text(encoding="utf-8")
    )
    assert export_eval_report_json_schema() == json.loads(
        (schemas_dir / "eval_report_v1.1.schema.json").read_text(encoding="utf-8")
    )


class _DummySubmit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: str


def test_loop_v2_soft_batch_overflow_dedup_isolation_raw_cap_and_turn_budget(
    tmp_path: Path,
) -> None:
    assert AGENT_LOOP_VERSION == "loop_v3"
    assert TOOL_IMPL_VERSION == "tools_v3"
    executed_keys: list[str] = []
    turn = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
        body = json.loads(req.content.decode("utf-8"))
        if turn == 1:
            # 5 readonly calls with max_readonly_calls_per_turn=3 -> 3 run, 2 BATCH_LIMIT_SKIPPED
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
                                        "id": f"c{i}",
                                        "type": "function",
                                        "function": {
                                            "name": "probe",
                                            "arguments": json.dumps({"k": f"k{i}"}),
                                        },
                                    }
                                    for i in range(1, 6)
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
                },
            )
        if turn == 2:
            # Verify all 5 tool_call_ids got valid JSON tool messages, and re-issue skipped k4!
            tool_msgs = [m for m in body["messages"] if m.get("role") == "tool"]
            assert [m["tool_call_id"] for m in tool_msgs] == ["c1", "c2", "c3", "c4", "c5"]
            assert json.loads(tool_msgs[3]["content"])["status_code"] == "BATCH_LIMIT_SKIPPED"
            assert json.loads(tool_msgs[4]["content"])["status_code"] == "BATCH_LIMIT_SKIPPED"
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
                                        "id": "c6",
                                        "type": "function",
                                        "function": {
                                            "name": "probe",
                                            "arguments": json.dumps({"k": "k4"}),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 10, "total_tokens": 70},
                },
            )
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
                                    "id": "s1",
                                    "type": "function",
                                    "function": {
                                        "name": "finish",
                                        "arguments": json.dumps({"verdict": "OK"}),
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 70, "completion_tokens": 10, "total_tokens": 80},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "loop.db",
    )
    cfg = AgentLoopConfig(
        tier="strong",
        max_steps=4,
        readonly_tool_names=frozenset({"probe"}),
        terminal_tool_name="finish",
        terminal_schema=_DummySubmit,
        tools_all=(
            {"type": "function", "function": {"name": "probe", "parameters": {"type": "object"}}},
            {
                "type": "function",
                "function": {"name": "finish", "parameters": _DummySubmit.model_json_schema()},
            },
        ),
        tools_terminal_only=(
            {
                "type": "function",
                "function": {"name": "finish", "parameters": _DummySubmit.model_json_schema()},
            },
        ),
        max_readonly_calls_per_turn=3,
    )

    def _run_probe(step: int, _cid: str, name: str, args: dict[str, Any]) -> AgentToolObservation:
        executed_keys.append(str(args["k"]))
        return AgentToolObservation(
            observation_json=json.dumps({"ok": True, "k": args["k"]}),
            trace_step=AgentTraceStep(step_index=step, tool_name=name, ok=True, status_code="OK"),
        )

    with TieredModelGateway(
        settings, transport=httpx.MockTransport(handler), sleep=lambda _: None
    ) as gw:
        out = BoundedAgentLoop(gw, cfg).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_run_probe,
        )

    assert out.terminated_reason == "SUBMITTED"
    assert out.payload is not None and out.payload.verdict == "OK"
    # k4 was soft-skipped on turn 1 (NOT added to dedup set) and actually executed on turn 2!
    assert executed_keys == ["k1", "k2", "k3", "k4"]
    assert sum(1 for s in out.trace if s.status_code == "BATCH_LIMIT_SKIPPED") == 2

    # > MAX_RAW_TOOL_CALLS_PER_TURN (32) triggers hard PROTOCOL_ERROR
    def overflow_raw_handler(_req: httpx.Request) -> httpx.Response:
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
                                    "id": f"r{i}",
                                    "type": "function",
                                    "function": {"name": "probe", "arguments": "{}"},
                                }
                                for i in range(MAX_RAW_TOOL_CALLS_PER_TURN + 1)
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
            },
        )

    with TieredModelGateway(
        settings, transport=httpx.MockTransport(overflow_raw_handler), sleep=lambda _: None
    ) as gw:
        out_raw = BoundedAgentLoop(gw, cfg).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_run_probe,
        )
    assert out_raw.terminated_reason == "PROTOCOL_ERROR"


def test_search_code_literal_zero_redos_symlink_and_scan_budget(tmp_path: Path) -> None:
    repo = tmp_path / "search_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        '@app.route("/api/run")\ndef run_cmd():\n    pattern = ".*(a+)+$"\n    return pattern\n',
        encoding="utf-8",
    )
    (repo / ".env").write_text('@app.route("/api/run")\nSECRET=sk-top-secret\n', encoding="utf-8")
    (repo / "app" / "linked.py").symlink_to(repo / "app" / "routes.py")

    with create_staging_view(repo) as staging:
        sb = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        disp = ToolDispatcher(sb, deduplicate=False)

        res1 = disp.execute_readonly(
            step_index=1,
            tool_call_id="s1",
            tool_name="search_code",
            arguments={"query": '@app.route("/api/', "path_glob": "**/*.py"},
        )
        obs1 = json.loads(res1.observation_json)
        assert obs1["ok"] is True
        assert len(obs1["hits"]) == 1
        assert obs1["hits"][0]["file_path"] == "app/routes.py"
        assert obs1["hits"][0]["line"] == 1
        assert ".env" not in res1.observation_json
        assert "linked.py" not in res1.observation_json

        # Evil regex-like pattern treated purely as literal substring (0 ReDoS!)
        res2 = disp.execute_readonly(
            step_index=2,
            tool_call_id="s2",
            tool_name="search_code",
            arguments={"query": ".*(a+)+$"},
        )
        obs2 = json.loads(res2.observation_json)
        assert obs2["ok"] is True
        assert len(obs2["hits"]) == 1

        # Invalid single-char or newline query rejected
        res_bad = disp.execute_readonly(
            step_index=3,
            tool_call_id="s3",
            tool_name="search_code",
            arguments={"query": "a\nb"},
        )
        assert json.loads(res_bad.observation_json)["status_code"] == "INVALID_ARGUMENT"


def test_rsi_pre_attribution_holdout_overlap_and_search_train_case_code(tmp_path: Path) -> None:
    # 1. Overlapping Train/Holdout source rejected BEFORE attribution/LLM even in --offline mode!
    shared_dir = tmp_path / "shared_src"
    (shared_dir / "app").mkdir(parents=True)
    (shared_dir / "app" / "routes.py").write_text("def f(): return 1\n", encoding="utf-8")
    overlap_manifest = tmp_path / "overlap.yaml"
    overlap_manifest.write_text(
        yaml.safe_dump(
            {
                "dataset_name": "overlap_test",
                "cases": [
                    {
                        "case_id": "t1",
                        "split": "train",
                        "language": "python",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": str(shared_dir),
                        "post_patch_ref": str(shared_dir),
                        "target_file": "app/routes.py",
                        "target_lines": [1, 1],
                    },
                    {
                        "case_id": "h1",
                        "split": "holdout",
                        "language": "python",
                        "cwe_tag": "CWE-78:CommandInjection",
                        "source_kind": "local_dir",
                        "pre_patch_ref": str(shared_dir),
                        "post_patch_ref": str(shared_dir),
                        "target_file": "app/routes.py",
                        "target_lines": [1, 1],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded_overlap = load_benchmark_manifest(overlap_manifest)
    exp_cfg = load_experiment_config(
        cli={"cache_path": tmp_path / "cache" / "ov.db", "proposer_mode": "deterministic"}
    )
    evo_rep = run_controlled_evolution(
        loaded_overlap,
        exp_cfg,
        repo_root=REPO_ROOT,
        max_rounds=1,
        dry_run=True,
        offline=True,
        skip_binary_check=True,
    )
    assert evo_rep.run_status == "CONFIG_ERROR"
    assert evo_rep.stop_reason == "CONFIG_ERROR"
    assert evo_rep.initial_baseline is None

    # 2. search_train_case_code works across mixed Python + TS Train cases and denies Holdout
    bench = load_benchmark_manifest(
        REPO_ROOT / "benchmarks" / "real_cve_pairs_v1" / "manifest.yaml"
    )
    snap = snapshot_mutable_artifacts(REPO_ROOT)
    train_subset = [
        c
        for c in bench.manifest.cases
        if c.case_id in {"py_flask_custom_exec_arg1", "ts_express_custom_shell_arg1"}
    ]
    with TrainOnlyEvolutionSandbox(bench, train_subset, snap) as sb:
        obs_ts = sb.execute_readonly(
            step_index=1,
            tool_call_id="e1",
            tool_name="search_train_case_code",
            arguments={
                "case_id": "ts_express_custom_shell_arg1",
                "version": "pre",
                "query": "shellBridge.invoke(",
            },
        )
        data_ts = json.loads(obs_ts.observation_json)
        assert data_ts["ok"] is True
        assert any(h["file_path"] == "src/service.ts" for h in data_ts["hits"])

        # Holdout case_id is denied
        obs_holdout = sb.execute_readonly(
            step_index=2,
            tool_call_id="e2",
            tool_name="search_train_case_code",
            arguments={
                "case_id": "ts_express_custom_shell_holdout",
                "version": "pre",
                "query": "shellBridge",
            },
        )
        assert json.loads(obs_holdout.observation_json)["status_code"] == "DENIED_POLICY"


def _make_sim_yasa(tmp_path: Path) -> Path:
    sim = tmp_path / "sim_yasa.py"
    sim.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        "out = Path(sys.argv[2])\n"
        "out.mkdir(parents=True, exist_ok=True)\n"
        "(out / 'report.sarif').write_text(\n"
        "    json.dumps({'version': '2.1.0', 'runs': [{'results': []}]}), encoding='utf-8'\n"
        ")\n",
        encoding="utf-8",
    )
    return sim


def test_six_way_ablation_offline_zero_http_dynamic_svg_and_cli_package_disclosure(
    tmp_path: Path,
) -> None:
    sim = _make_sim_yasa(tmp_path)
    bench_path = REPO_ROOT / "benchmarks" / "real_cve_pairs_v1" / "manifest.yaml"
    http_calls = 0

    def fail_http(_req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(500)

    # 1. Offline 6-way ablation on 14-case Python + JS/TS benchmark emits ZERO HTTP requests!
    code, _lines, eval_rep = execute_eval(
        bench_path,
        output_dir=tmp_path / "eval_out",
        baselines=(
            "pure_yasa_default",
            "single_pass_llm",
            "yasa_single_shot",
            "yasa_agent_round_0",
            "yasa_agent_locator",
            "yasa_agent_round_n",
        ),
        base_dir=REPO_ROOT,
        offline=True,
        cli_overrides={
            "fast": [{"base_url": "http://127.0.0.1:3425/v1", "model": "fast-m"}],
            "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "strong-m"}],
            "eval_max_llm_calls": 50,
            "eval_max_total_tokens": 200_000,
            "cache_path": tmp_path / "cache" / "eval6.db",
        },
        transport=httpx.MockTransport(fail_http),
        skip_binary_check=True,
        command_builder=lambda s, _r, out: [sys.executable, str(sim), str(s), str(out)],
        yasa_version_override="0.2.30-sim",
    )
    assert http_calls == 0
    assert eval_rep is not None
    assert code in {0, 4}
    assert len(eval_rep.baselines) == 6
    assert {c.language for c in eval_rep.baselines[0].case_outcomes} == {
        "python",
        "javascript",
        "typescript",
    }

    # Dynamic SVG chart supports 0, 1, 2, 4, 6 baselines without error or script injection
    for n in (0, 1, 2, 4, 6):
        sub_rep = eval_rep.model_copy(update={"baselines": eval_rep.baselines[:n]})
        chart = build_baseline_bar_chart(sub_rep.baselines)
        assert len(chart.groups) == n
        html = render_eval_html(sub_rep)
        assert "<script" not in html.lower()
        if n > 0:
            assert "<svg" in html

    # 2. CLI rejects duplicate baselines with exit 2
    runner = CliRunner()
    dup_res = runner.invoke(
        app,
        [
            "eval",
            "--dataset",
            str(bench_path),
            "--output",
            str(tmp_path / "dup_out"),
            "-b",
            "pure_yasa_default",
            "-b",
            "pure_yasa_default",
            "--offline",
        ],
    )
    assert dup_res.exit_code == 2

    # 3. CLI three-state --enable-locator / --max-tools-per-turn validation
    bad_tools = runner.invoke(
        app,
        [
            "audit",
            str(
                REPO_ROOT
                / "benchmarks"
                / "real_cve_pairs_v1"
                / "cases"
                / "py_flask_cmd_archive"
                / "pre"
            ),
            "--output",
            str(tmp_path / "bad_audit_out"),
            "--max-tools-per-turn",
            "0",
            "--offline",
        ],
    )
    assert bad_tools.exit_code == 2

    # 4. End-to-end package-disclosure CLI with frozen 1.1 audit report + --target-root + leads
    frozen_finding = NormalizedFinding(
        finding_id="a1b2c3d4e5f60718",
        checker_id="taint_flow_python_input",
        rule_name="taint_flow_python_input",
        cwe_tag="CWE-78:CommandInjection",
        entrypoint_file="app/routes.py",
        entrypoint_func="trigger",
        entrypoint_attr="FastAPI",
        sink_file="app/runner.py",
        sink_line=5,
        sink_rule="subprocess.run",
        hops=[],
    )
    frozen_verdict = AuditVerdictV11(
        finding_id="a1b2c3d4e5f60718",
        status="HIGH_CONFIDENCE",
        confidence=0.95,
        falsification_summary="Direct shell=True concatenation with no allowlist.",
        remediation_suggestion="Use argument list with shell=False.",
        model_used="mock-strong",
        evidence=[
            EvidenceCitation(
                file_path="app/runner.py",
                start_line=5,
                end_line=5,
                symbol_or_quote="subprocess.run",
                reason="Command injection sink",
                verified=True,
            )
        ],
        checklist=[
            ChecklistItem(
                question="Is /api/archive reachable from untrusted callers?",
                file_path="app/routes.py",
                line=6,
                expected_if_vulnerable="YES",
            )
        ],
        verification_status="PASSED",
        hallucination_rejected=False,
        investigation_trace=[],
    )
    frozen_audit = AuditReportV11(
        schema_version="1.1",
        audit_mode="agent",
        run_id="pkg-demo-01",
        created_at=datetime(2026, 12, 27, tzinfo=UTC),
        app_version="0.1.0",
        yasa_version="0.2.30-sim",
        target_repo_name="demo-repo",
        repo_fingerprint="abc123",
        config_fingerprint="cfg123",
        rule_manifest=None,
        playbook_hashes={},
        run_status="COMPLETED",
        scan_diagnostics=ScanDiagnostics(
            run_status="COMPLETED",
            yasa_exit_code=0,
            yasa_version="0.2.30-sim",
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures={},
            files_scanned=5,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=1,
            mem_limit_env_mb=512,
            timeout_seconds=120,
            timed_out=False,
            log_excerpt="",
            warnings=[],
        ),
        findings=[frozen_finding],
        slices_summary=[],
        verdicts=[frozen_verdict],
        telemetry=RunTelemetry(
            stage_timings_ms={},
            llm_calls_used=1,
            llm_calls_limit=20,
            tokens_by_tier={"fast": 0, "strong": 100},
            usage_status="actual",
            cache_hits=0,
            cache_misses=1,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )
    report_dir = tmp_path / "inputs"
    report_dir.mkdir()
    frozen_json = report_dir / "audit_report.json"
    frozen_json.write_text(frozen_audit.model_dump_json(indent=2), encoding="utf-8")

    target_root = tmp_path / "target_repo"
    target_root.mkdir()
    bundle_out = tmp_path / "disclosure_bundle"

    pkg_code, _pkg_lines, pkg_res = execute_package_disclosure(
        frozen_json,
        output_dir=bundle_out,
        upstream_leads_dir=REPO_ROOT / "docs" / "upstream-leads",
        target_root=target_root,
    )
    assert pkg_code == 0
    assert pkg_res is not None
    assert pkg_res.eligible_count == 1
    assert pkg_res.target_root_checked is True
    assert (bundle_out / "DISCLOSURE_INDEX.md").is_file()
    assert (bundle_out / "advisories" / "a1b2c3d4e5f60718.md").is_file()
    manifest_data = json.loads((bundle_out / "manifest.json").read_text(encoding="utf-8"))
    assert "manifest.json" not in manifest_data["file_sha256"]
    for rel, expected_digest in manifest_data["file_sha256"].items():
        actual = hashlib.sha256((bundle_out / rel).read_bytes()).hexdigest()
        assert actual == expected_digest

    # Draft audit report rejected with exit 2 and zero write!
    draft_json = report_dir / "draft_audit.json"
    draft_audit = AuditReport.model_validate(
        {**frozen_audit.model_dump(mode="json"), "schema_version": "1.2-draft"}
    )
    draft_json.write_text(draft_audit.model_dump_json(indent=2), encoding="utf-8")
    draft_out = tmp_path / "draft_bundle"
    draft_code, _, _ = execute_package_disclosure(draft_json, output_dir=draft_out)
    assert draft_code == 2
    assert not draft_out.exists()

    # Output inside --target-root rejected with exit 2 and zero write!
    inside_out = target_root / "bundle"
    inside_code, _, _ = execute_package_disclosure(
        frozen_json, output_dir=inside_out, target_root=target_root
    )
    assert inside_code == 2
    assert not inside_out.exists()

    # Suppress unused imports in mypy/ruff while validating empty SplitMetrics / EvalReport model
    assert isinstance(
        SplitMetrics(
            tokens_by_tier={"fast": 0, "strong": 0},
            usage_status="none",
            cache_hits=0,
            cache_misses=0,
            total_cases=0,
            tp=0,
            fn=0,
            tn_patched=0,
            post_patch_fp=0,
            eval_error_count=0,
            budget_skipped_count=0,
            recall=0.0,
            precision=0.0,
            post_patch_fp_elimination_rate=0.0,
            f1=0.0,
            total_tokens=0,
            llm_calls_used=0,
        ),
        SplitMetrics,
    )
    assert isinstance(eval_rep, EvalReport)
    assert isinstance(eval_rep.baselines[0], BaselineResult)
    assert isinstance(eval_rep.baselines[0].case_outcomes[0], CaseEvalOutcome)
    # Audit CLI respects YAML enable_fast_locator when flag is omitted (three-state check)
    yaml_cfg = tmp_path / "audit_cfg.yaml"
    yaml_cfg.write_text(
        yaml.safe_dump(
            {
                "enable_fast_locator": True,
                "max_readonly_calls_per_turn": 6,
                "cache_path": str(tmp_path / "cache" / "a.db"),
            }
        ),
        encoding="utf-8",
    )
    a_code, _, a_rep = execute_audit(
        REPO_ROOT / "benchmarks" / "real_cve_pairs_v1" / "cases" / "py_flask_cmd_archive" / "pre",
        output_dir=tmp_path / "audit_out_ok",
        config_path=yaml_cfg,
        base_dir=REPO_ROOT,
        offline=True,
        skip_binary_check=True,
        command_builder=lambda s, _r, out: [sys.executable, str(sim), str(s), str(out)],
        yasa_version_override="0.2.30-sim",
    )
    assert a_code == 0 and a_rep is not None
    assert a_rep.schema_version == "1.2"
    assert eval_rep.schema_version == "1.1"

    # Post-freeze E2E: package-disclosure accepts frozen 1.2 AuditReport & 1.1 EvalReport
    frozen_12_json = report_dir / "audit_12.json"
    frozen_12 = AuditReport.model_validate(
        {
            **frozen_audit.model_dump(mode="json"),
            "schema_version": "1.2",
            "verdicts": [
                {
                    **frozen_verdict.model_dump(mode="json"),
                    "investigation_trace": [
                        {
                            "step_index": 1,
                            "tool_name": "search_code",
                            "ok": True,
                            "status_code": "OK",
                            "item_count": 2,
                            "elapsed_ms": 3,
                        },
                        {
                            "step_index": 2,
                            "tool_name": "locate_code_context",
                            "ok": True,
                            "status_code": "OK",
                            "item_count": 1,
                            "elapsed_ms": 15,
                        },
                    ],
                }
            ],
        }
    )
    frozen_12_json.write_text(frozen_12.model_dump_json(indent=2), encoding="utf-8")
    frozen_eval_11_json = report_dir / "eval_11.json"
    frozen_eval_11_json.write_text(eval_rep.model_dump_json(indent=2), encoding="utf-8")

    pkg12_out = tmp_path / "bundle_v12"
    p12_code, _, p12_res = execute_package_disclosure(
        frozen_12_json,
        output_dir=pkg12_out,
        eval_report_path=frozen_eval_11_json,
        target_root=target_root,
    )
    assert p12_code == 0 and p12_res is not None
    assert p12_res.eligible_count == 1
    assert p12_res.ablation_summary_path is not None
    assert p12_res.ablation_summary_path.is_file()
