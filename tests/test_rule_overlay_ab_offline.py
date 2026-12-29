"""Task 6.1 mandatory offline A/B gate simulating crawl4ai/deploy/docker/mcp_bridge.py:75."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

from yasasa.cli import execute_audit
from yasasa.config import Endpoint

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_mini_mcp_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "crawl4ai_mini"
    bridge_dir = repo / "deploy" / "docker"
    bridge_dir.mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "crawl4ai-mini"\ndependencies = ["httpx>=0.27", "fastapi"]\n'
    )
    lines = ["# padding line"] * 70
    lines.extend(
        [
            "import httpx",
            "",
            "async def proxy_fetch(url: str) -> str:",
            "    async with httpx.AsyncClient() as client:",
            "        resp = await client.get(url)",  # line 75!
            "        return resp.text",
        ]
    )
    (bridge_dir / "mcp_bridge.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return repo


def _yasa_sim_inspecting_merged_rules(captured_fsigs: list[set[str]]):
    def _builder(_staging_dir: Path, merged_rule_path: Path, report_dir: Path) -> list[str]:
        rules = json.loads(merged_rule_path.read_text(encoding="utf-8"))
        fsigs = {item["fsig"] for item in rules[0]["sinks"]["FuncCallTaintSink"]}
        captured_fsigs.append(fsigs)
        has_httpx_async_get = "httpx.AsyncClient.get" in fsigs
        results = []
        if has_httpx_async_get:
            results.append(
                {
                    "ruleId": "taint_flow_python_input",
                    "message": {"text": "CWE-918:SSRF httpx.AsyncClient.get"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "deploy/docker/mcp_bridge.py"},
                                "region": {"startLine": 75},
                            }
                        }
                    ],
                    "properties": {"sinkRule": "httpx.AsyncClient.get"},
                }
            )
        sarif = {"version": "2.1.0", "runs": [{"results": results}]}
        summary = {
            "filesScanned": 1,
            "entrypointsCount": 1,
            "sourcesCount": 0,
            "sinksCount": len(fsigs),
        }
        script = (
            "import pathlib, sys; "
            "rep = pathlib.Path(sys.argv[1]); rep.mkdir(parents=True, exist_ok=True); "
            f"(rep / 'report.sarif').write_text({json.dumps(sarif)!r}, encoding='utf-8'); "
            f"(rep / 'scan_summary.json').write_text({json.dumps(summary)!r}, encoding='utf-8')"
        )
        return [sys.executable, "-c", script, str(report_dir)]

    return _builder


def test_offline_ab_off_misses_httpx_async_client_get_while_auto_recovers_it(
    tmp_path: Path,
) -> None:
    repo = _build_mini_mcp_repo(tmp_path)
    out = tmp_path / "out"

    # Baseline (A): --rule-overlay off -> base bundle lacks httpx.AsyncClient.get
    off_fsigs: list[set[str]] = []
    code_off, _lines_off, rep_off = execute_audit(
        repo,
        output_dir=out / "off",
        base_dir=REPO_ROOT,
        cli_overrides={
            "rule_overlay_mode": "off",
            "cache_path": tmp_path / "off_cache.db",
        },
        command_builder=_yasa_sim_inspecting_merged_rules(off_fsigs),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code_off == 0 and rep_off is not None
    assert "httpx.AsyncClient.get" not in off_fsigs[0]
    assert len(rep_off.findings) == 0
    assert not (out / "off" / rep_off.run_id / "rule_overlay.json").exists()

    # Experiment (B): --rule-overlay auto -> Stage 0 discovers & anchors httpx.AsyncClient.get
    call_n = {"i": 0}

    def mock_llm(_req: httpx.Request) -> httpx.Response:
        call_n["i"] += 1
        if call_n["i"] == 1:
            tc = {
                "id": "call_recon",
                "type": "function",
                "function": {
                    "name": "submit_rule_overlay",
                    "arguments": json.dumps(
                        {
                            "sources": [],
                            "sinks": [
                                {
                                    "yasa_kind": "FuncCallTaintSink",
                                    "fsig": "httpx.AsyncClient.get",
                                    "args": [0],
                                    "cwe_tag": "CWE-918:SSRF",
                                    "rationale": (
                                        "Async HTTP client fetches dynamic URL in MCP bridge"
                                    ),
                                    "anchor_file": "deploy/docker/mcp_bridge.py",
                                    "anchor_line": 75,
                                    "anchor_symbol_or_quote": "client.get(url)",
                                }
                            ],
                            "sanitizers": [],
                            "entrypoints": [],
                        }
                    ),
                },
            }
        else:
            tc = {
                "id": "call_critic",
                "type": "function",
                "function": {
                    "name": "submit_verdict",
                    "arguments": json.dumps(
                        {
                            "status": "HIGH_CONFIDENCE",
                            "confidence": 0.9,
                            "falsification_summary": (
                                "Unvalidated URL passed directly into httpx.AsyncClient.get."
                            ),
                            "remediation_suggestion": (
                                "Enforce an explicit host/scheme allowlist before calling get()."
                            ),
                            "evidence": [
                                {
                                    "file_path": "deploy/docker/mcp_bridge.py",
                                    "start_line": 75,
                                    "end_line": 75,
                                    "symbol_or_quote": "client.get(url)",
                                    "reason": "Direct SSRF sink call",
                                }
                            ],
                            "checklist": [],
                        }
                    ),
                },
            }
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {"role": "assistant", "content": None, "tool_calls": [tc]},
                    }
                ],
                "usage": {"prompt_tokens": 60, "completion_tokens": 40, "total_tokens": 100},
            },
        )

    auto_fsigs: list[set[str]] = []
    code_auto, lines_auto, rep_auto = execute_audit(
        repo,
        output_dir=out / "auto",
        base_dir=REPO_ROOT,
        cli_overrides={
            "rule_overlay_mode": "auto",
            "strong": [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-m")],
            "cache_path": tmp_path / "auto_cache.db",
        },
        transport=httpx.MockTransport(mock_llm),
        command_builder=_yasa_sim_inspecting_merged_rules(auto_fsigs),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
    )
    assert code_auto == 0 and rep_auto is not None
    assert "httpx.AsyncClient.get" in auto_fsigs[0]
    assert len(rep_auto.findings) == 1
    assert rep_auto.verdicts[0].status == "HIGH_CONFIDENCE"
    assert any("RuleOverlay=APPLIED" in line for line in lines_auto)
    overlay_file = out / "auto" / rep_auto.run_id / "rule_overlay.json"
    assert overlay_file.is_file()
    overlay_data = json.loads(overlay_file.read_text(encoding="utf-8"))
    assert overlay_data["schema_version"] == "rule_overlay_v1"
    assert overlay_data["sinks"][0]["fsig"] == "httpx.AsyncClient.get"
    assert overlay_data["sinks"][0]["anchor_line"] == 75
    assert rep_auto.rule_manifest is not None
    assert rep_auto.rule_manifest.rule_bundle_hash != rep_off.rule_manifest.rule_bundle_hash  # type: ignore[union-attr]
