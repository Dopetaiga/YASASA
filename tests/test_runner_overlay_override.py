"""Tests for runner rule_bundle_override in run_scan() and run_sharded_scan()."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from yasasa.artifacts import load_rule_bundle
from yasasa.config import Settings
from yasasa.recon.merge import merge_rule_overlay
from yasasa.recon.schemas import OverlaySinkRule, RuleOverlay
from yasasa.runner import YasaPythonRunner, create_staging_view, run_sharded_scan

REPO_ROOT = Path(__file__).resolve().parent.parent


def _fake_yasa_cmd(captured_rules: list[str]):
    def _builder(_staging_dir: Path, merged_rule_path: Path, report_dir: Path) -> list[str]:
        captured_rules.append(merged_rule_path.read_text(encoding="utf-8"))
        sarif = json.dumps({"version": "2.1.0", "runs": [{"results": []}]})
        summary = json.dumps(
            {"filesScanned": 1, "entrypointsCount": 1, "sourcesCount": 0, "sinksCount": 1}
        )
        script = (
            "import pathlib, sys; "
            "rep = pathlib.Path(sys.argv[1]); rep.mkdir(parents=True, exist_ok=True); "
            f"(rep / 'report.sarif').write_text({sarif!r}, encoding='utf-8'); "
            f"(rep / 'scan_summary.json').write_text({summary!r}, encoding='utf-8')"
        )
        return [sys.executable, "-c", script, str(report_dir)]

    return _builder


def test_run_scan_and_sharded_scan_accept_rule_bundle_override(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "svc_a").mkdir(parents=True)
    (repo / "svc_b").mkdir(parents=True)
    (repo / "svc_a" / "a.py").write_text("import httpx\n")
    (repo / "svc_b" / "b.py").write_text("import httpx\n")

    base = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=REPO_ROOT)
    overlay = RuleOverlay(
        language="python",
        checker_ids=["taint_flow_python_input"],
        repo_fingerprint="1" * 64,
        base_rule_bundle_hash=base.manifest.rule_bundle_hash,
        sinks=[
            OverlaySinkRule(
                fsig="httpx.AsyncClient.get",
                args=[0],
                cwe_tag="CWE-918:SSRF",
                rationale="Async HTTP client fetch missing from base bundle",
                anchor_file="svc_a/a.py",
                anchor_line=1,
                anchor_symbol_or_quote="import httpx",
            )
        ],
    )
    merged = merge_rule_overlay(base, overlay)
    runner = YasaPythonRunner(Settings())

    captured: list[str] = []
    res = runner.run_scan(
        repo,
        rule_paths=["artifacts/rules/python_mvp_cwe.json"],
        base_dir=REPO_ROOT,
        command_builder=_fake_yasa_cmd(captured),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
        rule_bundle_override=merged.bundle,
    )
    assert res.diagnostics.run_status == "COMPLETED"
    assert res.rule_manifest is not None
    assert res.rule_manifest.rule_bundle_hash == merged.effective_rule_bundle_hash
    assert res.rule_manifest.rule_files == [*base.manifest.rule_files, "rule_overlay.json"]
    assert all("/tmp" not in p for p in res.rule_manifest.rule_files)
    parsed_rules = json.loads(captured[0])
    assert any(
        s["fsig"] == "httpx.AsyncClient.get" for s in parsed_rules[0]["sinks"]["FuncCallTaintSink"]
    )

    # Sharded scan forwards rule_bundle_override to every shard
    sharded_captured: list[str] = []
    with create_staging_view(repo) as full_staging:
        sres = run_sharded_scan(
            runner,
            repo,
            full_staging=full_staging,
            rule_paths=["artifacts/rules/python_mvp_cwe.json"],
            base_dir=REPO_ROOT,
            command_builder=_fake_yasa_cmd(sharded_captured),
            skip_binary_check=True,
            yasa_version_override="0.2.30-sim",
            rule_bundle_override=merged.bundle,
        )
    assert sres.diagnostics.run_status == "COMPLETED"
    assert len(sharded_captured) == 2
    assert sres.rule_manifest is not None
    assert sres.rule_manifest.rule_bundle_hash == merged.effective_rule_bundle_hash
    for raw in sharded_captured:
        assert "httpx.AsyncClient.get" in raw
