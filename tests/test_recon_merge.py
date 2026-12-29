"""Unit tests for deterministic canonical merging (yasasa.recon.merge)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from yasasa.artifacts import load_rule_bundle
from yasasa.recon.merge import compute_rule_overlay_hash, merge_rule_overlay
from yasasa.recon.schemas import (
    OverlayEntrypointRule,
    OverlaySanitizerRule,
    OverlaySinkRule,
    OverlaySourceRule,
    RuleOverlay,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_overlay(base_hash: str, *, reversed_order: bool, model_used: str | None) -> RuleOverlay:
    sinks = [
        OverlaySinkRule(
            fsig="httpx.AsyncClient.get",
            args=[0],
            cwe_tag="CWE-918:SSRF",
            rationale="Async HTTP client fetch in MCP bridge",
            anchor_file="deploy/docker/mcp_bridge.py",
            anchor_line=75,
            anchor_symbol_or_quote="client.get",
        ),
        OverlaySinkRule(
            fsig="custom.shell_exec",
            args=[0],
            cwe_tag="CWE-78:CommandInjection",
            rationale="Custom helper delegates directly to shell",
            anchor_file="app/cmd.py",
            anchor_line=12,
            anchor_symbol_or_quote="shell_exec",
        ),
    ]
    if reversed_order:
        sinks = list(reversed(sinks))

    return RuleOverlay(
        language="python",
        checker_ids=["taint_flow_python_input"],
        repo_fingerprint="a" * 64,
        base_rule_bundle_hash=base_hash,
        model_used=model_used,
        sources=[
            OverlaySourceRule(
                path="ctx.tool_args",
                rationale="MCP tool arguments carry untrusted user input",
                anchor_file="deploy/docker/mcp_bridge.py",
                anchor_line=40,
                anchor_symbol_or_quote="tool_args",
            )
        ],
        sinks=sinks,
        sanitizers=[
            OverlaySanitizerRule(
                fsig="validate_allowed_host",
                rationale="Strict allowlist check rejects disallowed hosts",
                anchor_file="deploy/docker/security.py",
                anchor_line=10,
                anchor_symbol_or_quote="validate_allowed_host",
            )
        ],
        entrypoints=[
            OverlayEntrypointRule(
                kind="HTTP",
                file_path="deploy/docker/server.py",
                func_name="handle_fetch",
                rationale="FastAPI route wrapper exposes HTTP handler",
                anchor_file="deploy/docker/server.py",
                anchor_line=29,
                anchor_symbol_or_quote="def handle_fetch",
            )
        ],
    )


def test_merge_is_order_independent_and_preserves_base_rules_bytes() -> None:
    py_rule_path = REPO_ROOT / "artifacts" / "rules" / "python_mvp_cwe.json"
    js_rule_path = REPO_ROOT / "artifacts" / "rules" / "js_ts_mvp_cwe.json"
    py_before = _sha256_file(py_rule_path)
    js_before = _sha256_file(js_rule_path)

    base = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=REPO_ROOT)
    ov1 = _make_overlay(base.manifest.rule_bundle_hash, reversed_order=False, model_used="model-a")
    ov2 = _make_overlay(base.manifest.rule_bundle_hash, reversed_order=True, model_used="model-b")

    assert compute_rule_overlay_hash(ov1) == compute_rule_overlay_hash(ov2)

    m1 = merge_rule_overlay(base, ov1)
    m2 = merge_rule_overlay(base, ov2)

    assert m1.bundle.to_json() == m2.bundle.to_json()
    assert m1.effective_rule_bundle_hash == m2.effective_rule_bundle_hash
    assert m1.overlay_hash == m2.overlay_hash
    assert m1.effective_rule_bundle_hash != base.manifest.rule_bundle_hash
    assert m1.bundle.manifest.rule_bundle_hash == m1.effective_rule_bundle_hash

    # Logical name only, never a temp host path!
    assert m1.bundle.manifest.rule_files == [*base.manifest.rule_files, "rule_overlay.json"]
    assert all("/tmp" not in p for p in m1.bundle.manifest.rule_files)

    # Custom entrypoints safely skipped by default with count recorded
    assert m1.skipped_entrypoints == ("HTTP:deploy/docker/server.py:handle_fetch",)
    assert m1.bundle.merged_rules[0]["entrypoints"] == []

    # Opt-in entrypoints merge emits YASA's verified {attribute, filePath, functionName} schema
    m_ep = merge_rule_overlay(base, ov1, include_entrypoints=True)
    assert m_ep.skipped_entrypoints == ()
    assert m_ep.bundle.merged_rules[0]["entrypoints"] == [
        {
            "attribute": "HTTP",
            "filePath": "/deploy/docker/server.py",
            "functionName": "handle_fetch",
        }
    ]

    # Unscoped overlay source normalizes empty scopeFile/scopeFunc to YASA's "all"
    src_entries = m1.bundle.merged_rules[0]["sources"]["TaintSource"]
    assert src_entries == [
        {
            "path": "ctx.tool_args",
            "scopeFile": "all",
            "scopeFunc": "all",
        }
    ]

    # Merged JSON contains httpx.AsyncClient.get, custom source, and sanitizer
    sinks = m1.bundle.merged_rules[0]["sinks"]["FuncCallTaintSink"]
    fsigs = {item["fsig"] for item in sinks}
    assert "httpx.AsyncClient.get" in fsigs
    assert "custom.shell_exec" in fsigs

    # Base files completely untouched!
    assert _sha256_file(py_rule_path) == py_before
    assert _sha256_file(js_rule_path) == js_before


def test_scopefile_normalization_for_global_and_scoped_sources() -> None:
    base = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=REPO_ROOT)
    overlay = RuleOverlay(
        language="python",
        checker_ids=["taint_flow_python_input"],
        repo_fingerprint="b" * 64,
        base_rule_bundle_hash=base.manifest.rule_bundle_hash,
        sources=[
            OverlaySourceRule(
                path="arguments",
                scope_file="deploy/docker/mcp_bridge.py",
                scope_func="call_tool",
                rationale="Scoped MCP tool arguments parameter",
                anchor_file="deploy/docker/mcp_bridge.py",
                anchor_line=157,
                anchor_symbol_or_quote="arguments",
            ),
            OverlaySourceRule(
                path="req.body",
                scope_file="all",
                scope_func="",
                rationale="Explicit global all scope source",
                anchor_file="deploy/docker/server.py",
                anchor_line=12,
                anchor_symbol_or_quote="req.body",
            ),
            OverlaySourceRule(
                path="req.query",
                scope_file="",
                scope_func="",
                rationale="Default empty scope normalizes to all",
                anchor_file="deploy/docker/server.py",
                anchor_line=15,
                anchor_symbol_or_quote="req.query",
            ),
        ],
    )
    merged = merge_rule_overlay(base, overlay)
    by_path = {
        entry["path"]: entry for entry in merged.bundle.merged_rules[0]["sources"]["TaintSource"]
    }
    assert by_path["arguments"] == {
        "path": "arguments",
        "scopeFile": "/deploy/docker/mcp_bridge.py",
        "scopeFunc": "call_tool",
    }
    assert by_path["req.body"] == {
        "path": "req.body",
        "scopeFile": "all",
        "scopeFunc": "all",
    }
    assert by_path["req.query"] == {
        "path": "req.query",
        "scopeFile": "all",
        "scopeFunc": "all",
    }
    assert all(not entry["scopeFile"].startswith(("/home/", "/tmp/")) for entry in by_path.values())
