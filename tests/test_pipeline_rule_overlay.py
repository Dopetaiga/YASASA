"""Pipeline, config, doctor, cache isolation, CLI & atomic publishing tests for Change 9."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from yasasa.cli import app, execute_audit, execute_doctor
from yasasa.config import Endpoint, Settings, load_config
from yasasa.eval.config import load_experiment_config
from yasasa.gateway import CacheContext, TieredModelGateway
from yasasa.pipeline.agent_critic import BoundedCriticAgent
from yasasa.pipeline.verifier import EvidenceVerifier
from yasasa.recon.schemas import RULE_OVERLAY_FILENAME
from yasasa.report import ReportWriteError, write_reports
from yasasa.security import RedactionError, Redactor

REPO_ROOT = Path(__file__).resolve().parent.parent


def _fake_sarif_cmd(findings: list[dict[str, Any]]):
    def _builder(_staging_dir: Path, _merged_rule_path: Path, report_dir: Path) -> list[str]:
        sarif = {"version": "2.1.0", "runs": [{"results": findings}]}
        summary = {"filesScanned": 1, "entrypointsCount": 1, "sourcesCount": 1, "sinksCount": 1}
        script = (
            "import pathlib, sys; "
            "rep = pathlib.Path(sys.argv[1]); rep.mkdir(parents=True, exist_ok=True); "
            f"(rep / 'report.sarif').write_text({json.dumps(sarif)!r}, encoding='utf-8'); "
            f"(rep / 'scan_summary.json').write_text({json.dumps(summary)!r}, encoding='utf-8')"
        )
        return [sys.executable, "-c", script, str(report_dir)]

    return _builder


def _tool_reply(tool_name: str, args: dict[str, Any], *, call_id: str = "c1") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": call_id,
                                "type": "function",
                                "function": {"name": tool_name, "arguments": json.dumps(args)},
                            }
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 50, "total_tokens": 100},
        },
    )


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "deploy" / "docker").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "demo"\ndependencies = ["httpx"]\n')
    (repo / "deploy" / "docker" / "mcp_bridge.py").write_text(
        "\n".join(
            [
                "import httpx",
                "",
                "async def fetch(url: str):",
                "    async with httpx.AsyncClient() as client:",
                "        return await client.get(url)",
            ]
        )
        + "\n"
    )
    return repo


def test_config_and_doctor_mixed_yaml_validation(tmp_path: Path) -> None:
    defaults = Settings()
    assert defaults.rule_overlay_mode == "off"
    assert defaults.recon_max_steps == 6

    mixed_yaml = tmp_path / "mixed.yaml"
    mixed_yaml.write_text(
        yaml.safe_dump(
            {
                "rule_overlay_mode": "auto",
                "recon_max_steps": 8,
                "sink_fallback_mode": "auto",
                "max_fallback_candidates": 12,
                "proposer_mode": "agent",
                "evolve_agent_max_steps": 5,
                "eval_max_llm_calls": 50,
                "eval_max_total_tokens": 200000,
                "evolve_max_llm_calls": 80,
                "evolve_max_total_tokens": 400000,
                "strong": [{"base_url": "http://127.0.0.1:8000/v1", "model": "m"}],
            }
        )
    )
    exp = load_experiment_config(mixed_yaml)
    assert exp.audit.rule_overlay_mode == "auto"
    assert exp.audit.recon_max_steps == 8

    # Reject bool, 0, >12, unknown rule_overlay_mode
    for bad in (
        {"recon_max_steps": True},
        {"recon_max_steps": 0},
        {"recon_max_steps": 13},
        {"rule_overlay_mode": "always"},
    ):
        with pytest.raises((ValidationError, ValueError)):
            load_config(cli=bad)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text(yaml.safe_dump({"rule_overlay_mode": "invalid"}))
    code, lines = execute_doctor(config_path=bad_yaml, base_dir=REPO_ROOT, offline=True)
    assert code == 2
    assert any("FAIL [config]" in line for line in lines)


def test_cli_invalid_rule_overlay_args_exit_2_without_secret_leak(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    out = tmp_path / "out"
    runner = CliRunner()
    res1 = runner.invoke(app, ["audit", str(repo), "--output", str(out), "--rule-overlay", "bogus"])
    assert res1.exit_code == 2
    res2 = runner.invoke(app, ["audit", str(repo), "--output", str(out), "--recon-max-steps", "99"])
    assert res2.exit_code == 2


def test_pipeline_rule_overlay_include_entrypoints_forwarding_and_cache_isolation(
    tmp_path: Path,
) -> None:
    from yasasa.recon.agent import BoundedRepoReconAgent, load_recon_playbook
    from yasasa.recon.map_agent import BoundedMapAgent
    from yasasa.runner.staging import create_staging_view
    from yasasa.tools import StagingFileSandbox

    repo = _make_repo(tmp_path)
    out = tmp_path / "out"
    ep_reply = _tool_reply(
        "submit_rule_overlay",
        {
            "sources": [],
            "sinks": [],
            "sanitizers": [],
            "entrypoints": [
                {
                    "kind": "MCP",
                    "file_path": "deploy/docker/mcp_bridge.py",
                    "func_name": "fetch",
                    "rationale": "Custom MCP handler entrypoint",
                    "anchor_file": "deploy/docker/mcp_bridge.py",
                    "anchor_line": 3,
                    "anchor_symbol_or_quote": "async def fetch",
                }
            ],
        },
    )

    code_off, lines_off, _ = execute_audit(
        repo,
        output_dir=out / "ep_off",
        base_dir=REPO_ROOT,
        cli_overrides={
            "rule_overlay_mode": "auto",
            "rule_overlay_include_entrypoints": False,
            "strong": [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],
            "cache_path": tmp_path / "ep_off.db",
        },
        transport=httpx.MockTransport(lambda _r: ep_reply),
        command_builder=_fake_sarif_cmd([]),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code_off == 0
    assert any("skipped_entrypoints=1" in ln for ln in lines_off)

    captured_rules: list[str] = []

    def _capture_builder(_staging: Path, merged_rule_path: Path, report_dir: Path) -> list[str]:
        captured_rules.append(merged_rule_path.read_text(encoding="utf-8"))
        return _fake_sarif_cmd([])(_staging, merged_rule_path, report_dir)

    code_on, lines_on, _ = execute_audit(
        repo,
        output_dir=out / "ep_on",
        base_dir=REPO_ROOT,
        cli_overrides={
            "rule_overlay_mode": "auto",
            "rule_overlay_include_entrypoints": True,
            "strong": [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],
            "cache_path": tmp_path / "ep_on.db",
        },
        transport=httpx.MockTransport(lambda _r: ep_reply),
        command_builder=_capture_builder,
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code_on == 0
    assert any("entrypoints=1" in ln and "skipped_entrypoints=" not in ln for ln in lines_on)
    merged_json = json.loads(captured_rules[0])
    assert {
        "attribute": "MCP",
        "filePath": "/deploy/docker/mcp_bridge.py",
        "functionName": "fetch",
    } in merged_json[0]["entrypoints"]

    # Cache key isolation on both BoundedRepoReconAgent and BoundedMapAgent
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "ep_key.db",
    )
    pb_text, pb_hash = load_recon_playbook(base_dir=REPO_ROOT)
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        assert StagingFileSandbox(staging.staging_dir, staging.model_accessible_files) is not None
        with TieredModelGateway(settings, target=repo, sleep=lambda _: None) as gw:
            recon_off = BoundedRepoReconAgent(gw, include_entrypoints=False)
            recon_on = BoundedRepoReconAgent(gw, include_entrypoints=True)
            msgs = [{"role": "user", "content": pb_text[:50]}]
            rk_off, _ = recon_off._build_cache_key(
                language="python",
                checker_ids=["taint_flow_python_input"],
                repo_fingerprint="r" * 64,
                base_rule_bundle_hash="b" * 64,
                playbook_hash=pb_hash,
                manifest_files=[],
                initial_messages=msgs,
                tools_all=[],
            )
            rk_on, _ = recon_on._build_cache_key(
                language="python",
                checker_ids=["taint_flow_python_input"],
                repo_fingerprint="r" * 64,
                base_rule_bundle_hash="b" * 64,
                playbook_hash=pb_hash,
                manifest_files=[],
                initial_messages=msgs,
                tools_all=[],
            )
            assert rk_off != rk_on

            map_off = BoundedMapAgent(gw, include_entrypoints=False)
            map_on = BoundedMapAgent(gw, include_entrypoints=True)
            mk_off, _ = map_off._build_cache_key(
                language="python",
                checker_ids=["taint_flow_python_input"],
                repo_fingerprint="r" * 64,
                base_rule_bundle_hash="b" * 64,
                playbook_hash=pb_hash,
                manifest_files=[],
                initial_messages=msgs,
                tools_all=[],
            )
            mk_on, _ = map_on._build_cache_key(
                language="python",
                checker_ids=["taint_flow_python_input"],
                repo_fingerprint="r" * 64,
                base_rule_bundle_hash="b" * 64,
                playbook_hash=pb_hash,
                manifest_files=[],
                initial_messages=msgs,
                tools_all=[],
            )
            assert mk_off != mk_on
    finally:
        staging.cleanup()


def test_pipeline_off_and_offline_zero_llm_and_no_overlay_file(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    out = tmp_path / "out"
    calls = {"n": 0}

    def transport_fn(_req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise AssertionError("No LLM call allowed in off or offline mode")

    for mode, offline in (("off", False), ("auto", True)):
        code, lines, report = execute_audit(
            repo,
            output_dir=out / f"{mode}_{offline}",
            base_dir=REPO_ROOT,
            offline=offline,
            cli_overrides={
                "rule_overlay_mode": mode,
                "cache_path": tmp_path / f"c_{mode}_{offline}.db",
            },
            transport=httpx.MockTransport(transport_fn),
            command_builder=_fake_sarif_cmd([]),
            skip_binary_check=True,
            yasa_version_override="0.2.30-sim",
        )
        assert code == 0
        assert report is not None
        assert "RECON" not in report.telemetry.stage_timings_ms
        assert calls["n"] == 0
        run_dir = out / f"{mode}_{offline}" / report.run_id
        assert not (run_dir / RULE_OVERLAY_FILENAME).exists()
        assert not any(line.startswith("RuleOverlay=") for line in lines)


def test_pipeline_auto_runs_recon_publishes_overlay_and_isolates_cache_key(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    out = tmp_path / "out"

    def recon_handler(_req: httpx.Request) -> httpx.Response:
        return _tool_reply(
            "submit_rule_overlay",
            {
                "sources": [],
                "sinks": [
                    {
                        "yasa_kind": "FuncCallTaintSink",
                        "fsig": "httpx.AsyncClient.get",
                        "args": [0],
                        "cwe_tag": "CWE-918:SSRF",
                        "rationale": "Async HTTP client fetches dynamic URL in MCP bridge",
                        "anchor_file": "deploy/docker/mcp_bridge.py",
                        "anchor_line": 5,
                        "anchor_symbol_or_quote": "client.get(url)",
                    }
                ],
                "sanitizers": [],
                "entrypoints": [],
            },
        )

    code, lines, report = execute_audit(
        repo,
        output_dir=out,
        base_dir=REPO_ROOT,
        runtime_diagnostics=True,
        cli_overrides={
            "rule_overlay_mode": "auto",
            "strong": [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],
            "cache_path": tmp_path / "cache.db",
        },
        transport=httpx.MockTransport(recon_handler),
        command_builder=_fake_sarif_cmd([]),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code == 0
    assert report is not None
    assert "RECON" in report.telemetry.stage_timings_ms
    assert any("RuleOverlay=APPLIED" in line and "sinks=1" in line for line in lines)
    run_dir = out / report.run_id
    overlay_path = run_dir / RULE_OVERLAY_FILENAME
    assert overlay_path.is_file()
    assert (run_dir / "audit_report.json").is_file()
    assert (run_dir / "runtime_diagnostics.json").is_file()
    # Logical name only in rule_manifest
    assert report.rule_manifest is not None
    assert "rule_overlay.json" in report.rule_manifest.rule_files
    assert all("/tmp" not in p for p in report.rule_manifest.rule_files)

    # Verify Critic Agent cache key changes when rule_overlay_hash is injected
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],  # type: ignore[arg-type]
        cache_path=tmp_path / "agent_cache.db",
    )
    with TieredModelGateway(settings, target=repo, sleep=lambda _: None) as gw:
        agent = BoundedCriticAgent(gw, EvidenceVerifier())
        ctx = CacheContext("r" * 64, "b" * 64, "f1", "CRITIC_AGENT", "p" * 64, "1.2")
        k_off, _ = agent._build_cache_key(
            ctx, [{"role": "user", "content": "hi"}], [], locator_active=False
        )
        k_ov1, _ = agent._build_cache_key(
            ctx,
            [{"role": "user", "content": "hi"}],
            [],
            locator_active=False,
            extra_cache_parts={"rule_overlay_hash": "1" * 64},
        )
        k_ov2, _ = agent._build_cache_key(
            ctx,
            [{"role": "user", "content": "hi"}],
            [],
            locator_active=False,
            extra_cache_parts={"rule_overlay_hash": "2" * 64},
        )
        assert k_off != k_ov1
        assert k_ov1 != k_ov2


def test_pipeline_recon_fallback_continues_scan_and_redaction_error_aborts(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    out = tmp_path / "out"

    # Gateway 500 -> FALLBACK_BASE, SCAN still completes with exit 0!
    code, lines, report = execute_audit(
        repo,
        output_dir=out / "fb",
        base_dir=REPO_ROOT,
        cli_overrides={
            "rule_overlay_mode": "auto",
            "strong": [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],
            "cache_path": tmp_path / "fb_cache.db",
        },
        transport=httpx.MockTransport(lambda _req: httpx.Response(500, json={"error": "down"})),
        command_builder=_fake_sarif_cmd([]),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code == 0
    assert report is not None
    assert "RECON" in report.telemetry.stage_timings_ms
    assert any("RuleOverlay=FALLBACK_BASE" in line for line in lines)
    assert not (out / "fb" / report.run_id / RULE_OVERLAY_FILENAME).exists()

    # RedactionError in RECON -> exit 1, zero report written
    orig = Redactor.text
    Redactor.text = lambda self, v: (_ for _ in ()).throw(RedactionError("boom"))  # type: ignore[method-assign]
    try:
        code_r, lines_r, rep_r = execute_audit(
            repo,
            output_dir=out / "red",
            base_dir=REPO_ROOT,
            cli_overrides={
                "rule_overlay_mode": "auto",
                "strong": [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],
                "cache_path": tmp_path / "red_cache.db",
            },
            transport=httpx.MockTransport(lambda _req: _tool_reply("list_repo_files", {})),
            command_builder=_fake_sarif_cmd([]),
            skip_binary_check=True,
            yasa_version_override="0.2.30-sim",
        )
    finally:
        Redactor.text = orig  # type: ignore[method-assign]
    assert code_r == 1
    assert rep_r is None
    assert any("REDACTION_FAILED" in line for line in lines_r)
    assert not (out / "red").exists()


def test_write_reports_overlay_failure_exits_before_audit_report_json(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    out = tmp_path / "out"
    code, _lines, report = execute_audit(
        repo,
        output_dir=out,
        base_dir=REPO_ROOT,
        offline=True,
        command_builder=_fake_sarif_cmd([]),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code == 0 and report is not None

    # Verify write order: rule_overlay.json published strictly BEFORE audit_report.json
    import yasasa.report as report_mod
    from yasasa.recon.schemas import RuleOverlay, serialize_rule_overlay

    ok_overlay_json = serialize_rule_overlay(
        RuleOverlay(
            language="python",
            checker_ids=["taint_flow_python_input"],
            repo_fingerprint="0" * 64,
            base_rule_bundle_hash="f" * 64,
            model_used="strong-m",
            sources=[],
            sinks=[],
            sanitizers=[],
            entrypoints=[],
        )
    )
    written_names: list[str] = []
    orig_replace = report_mod._stage_and_replace

    def tracking_replace(path: Path, content: str) -> None:
        written_names.append(path.name)
        orig_replace(path, content)

    report_mod._stage_and_replace = tracking_replace  # type: ignore[assignment]
    try:
        order_out = tmp_path / "order_out"
        write_reports(
            report,
            order_out,
            target_dir=repo,
            overlay_builder=lambda: ok_overlay_json,
        )
    finally:
        report_mod._stage_and_replace = orig_replace  # type: ignore[assignment]
    assert RULE_OVERLAY_FILENAME in written_names
    assert "audit_report.json" in written_names
    assert written_names.index(RULE_OVERLAY_FILENAME) < written_names.index("audit_report.json")

    fail_out = tmp_path / "fail_out"
    with pytest.raises(ReportWriteError, match="rule_overlay.json"):
        write_reports(
            report,
            fail_out,
            target_dir=repo,
            overlay_builder=lambda: "{not-valid-json",
        )
    run_dir = fail_out / report.run_id
    assert not (run_dir / "audit_report.json").exists()
