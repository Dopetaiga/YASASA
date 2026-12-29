"""Unit tests for pure leaf module yasasa.recon.schemas (rule_overlay_v1)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from yasasa.recon.schemas import (
    MAX_OVERLAY_BYTES,
    MAX_OVERLAY_SINKS,
    MAX_OVERLAY_TOTAL_RULES,
    RULE_OVERLAY_SCHEMA_VERSION,
    OverlayEntrypointRule,
    OverlaySanitizerRule,
    OverlaySinkRule,
    OverlaySourceRule,
    RuleOverlay,
    RuleOverlaySummary,
    serialize_rule_overlay,
)
from yasasa.security import RedactionError


def _valid_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": RULE_OVERLAY_SCHEMA_VERSION,
        "language": "python",
        "checker_ids": ["taint_flow_python_input"],
        "repo_fingerprint": "0" * 64,
        "base_rule_bundle_hash": "f" * 64,
        "model_used": "strong-demo",
        "sources": [],
        "sinks": [
            {
                "yasa_kind": "FuncCallTaintSink",
                "fsig": "httpx.AsyncClient.get",
                "args": [0],
                "cwe_tag": "CWE-918:SSRF",
                "rationale": "Async HTTP client fetches dynamic URL in MCP bridge",
                "anchor_file": "deploy/docker/mcp_bridge.py",
                "anchor_line": 75,
                "anchor_symbol_or_quote": "client.get",
            }
        ],
        "sanitizers": [],
        "entrypoints": [],
    }
    payload.update(overrides)
    return payload


def _make_sink(i: int) -> dict[str, object]:
    return {
        "yasa_kind": "FuncCallTaintSink",
        "fsig": f"pkg.client.call_{i}",
        "args": [0],
        "cwe_tag": "CWE-918:SSRF",
        "rationale": f"Custom HTTP wrapper sink number {i} forwards URL",
        "anchor_file": "app/http.py",
        "anchor_line": i + 1,
        "anchor_symbol_or_quote": f"call_{i}",
    }


def _make_source(i: int) -> dict[str, object]:
    return {
        "yasa_kind": "TaintSource",
        "path": f"req.custom_{i}",
        "scope_file": "",
        "scope_func": "",
        "cwe_tag": None,
        "rationale": f"Custom request input helper {i} introduces user data",
        "anchor_file": "app/api.py",
        "anchor_line": i + 1,
        "anchor_symbol_or_quote": f"custom_{i}",
    }


def _make_sanitizer(i: int) -> dict[str, object]:
    return {
        "yasa_kind": "TaintSanitizer",
        "fsig": f"validate_safe_{i}",
        "cwe_tag": None,
        "rationale": f"Strict allowlist validator {i} rejects non-matching values",
        "anchor_file": "app/sec.py",
        "anchor_line": i + 1,
        "anchor_symbol_or_quote": f"validate_safe_{i}",
    }


def _make_entrypoint(i: int) -> dict[str, object]:
    return {
        "kind": "HTTP",
        "file_path": "app/routes.py",
        "func_name": f"handler_{i}",
        "rationale": f"Custom route wrapper registers handler {i} on router",
        "anchor_file": "app/routes.py",
        "anchor_line": i + 1,
        "anchor_symbol_or_quote": f"handler_{i}",
    }


def test_rule_overlay_v1_roundtrip_and_multilang() -> None:
    for lang in ("python", "javascript", "go", "java", "php"):
        raw = json.dumps(_valid_payload(language=lang, model_used=None))
        parsed = RuleOverlay.model_validate_json(raw, strict=True)
        assert parsed.language == lang
        assert parsed.model_used is None
        assert parsed.sinks[0].cwe_tag == "CWE-918:SSRF"
        serialized = serialize_rule_overlay(parsed)
        reparsed = RuleOverlay.model_validate_json(serialized, strict=True)
        assert reparsed == parsed


def test_rejects_extra_fields_and_invalid_schema_shapes() -> None:
    extra = _valid_payload(unknown_field="boom")
    with pytest.raises(ValidationError):
        RuleOverlay.model_validate(extra, strict=True)

    # Bad fsig (space, wildcard)
    for bad_fsig in ("httpx get", "httpx.*", "1invalid", ""):
        p = _valid_payload()
        p["sinks"] = [{**p["sinks"][0], "fsig": bad_fsig}]  # type: ignore[index]
        with pytest.raises(ValidationError):
            RuleOverlay.model_validate(p, strict=True)

    # Bad args (empty, negative, bool, >15, mixed wildcard)
    for bad_args in ([], [-1], [True], [16], ["*", 0], ["*", "*"]):
        p = _valid_payload()
        p["sinks"] = [{**p["sinks"][0], "args": bad_args}]  # type: ignore[index]
        with pytest.raises(ValidationError):
            RuleOverlay.model_validate(p, strict=True)

    # Missing or invalid cwe_tag
    for bad_cwe in (None, "", "CWE-0", "SSRF-918", "CWE-918:bad!tag"):
        p = _valid_payload()
        sink = dict(p["sinks"][0])  # type: ignore[index]
        if bad_cwe is None:
            sink.pop("cwe_tag")
        else:
            sink["cwe_tag"] = bad_cwe
        p["sinks"] = [sink]
        with pytest.raises(ValidationError):
            RuleOverlay.model_validate(p, strict=True)

    # Placeholder rationales rejected
    for stub in ("TBD", "placeholder", "placeholder text", "N/A", "待定", "none"):
        p = _valid_payload()
        p["sinks"] = [{**p["sinks"][0], "rationale": stub}]  # type: ignore[index]
        with pytest.raises(ValidationError):
            RuleOverlay.model_validate(p, strict=True)

    # Wildcard args ["*"] accepted
    wild = _valid_payload()
    wild["sinks"] = [{**wild["sinks"][0], "args": ["*"]}]  # type: ignore[index]
    assert RuleOverlay.model_validate(wild, strict=True).sinks[0].args == ["*"]


def test_rejects_count_and_byte_caps() -> None:
    too_many_sinks = _valid_payload(sinks=[_make_sink(i) for i in range(MAX_OVERLAY_SINKS + 1)])
    with pytest.raises(ValidationError):
        RuleOverlay.model_validate(too_many_sinks, strict=True)

    # Individual caps OK (20 + 20 + 20 + 1 = 61 > 60)
    too_many_total = _valid_payload(
        sources=[_make_source(i) for i in range(20)],
        sinks=[_make_sink(i) for i in range(20)],
        sanitizers=[_make_sanitizer(i) for i in range(20)],
        entrypoints=[_make_entrypoint(0)],
    )
    assert (
        len(too_many_total["sources"])  # type: ignore[arg-type]
        + len(too_many_total["sinks"])  # type: ignore[arg-type]
        + len(too_many_total["sanitizers"])  # type: ignore[arg-type]
        + len(too_many_total["entrypoints"])  # type: ignore[arg-type]
        == MAX_OVERLAY_TOTAL_RULES + 1
    )
    with pytest.raises(ValidationError):
        RuleOverlay.model_validate(too_many_total, strict=True)

    # Oversized serialized bytes > 64 KiB (even within 60 rules: 60 rules * ~1150 bytes)
    # Use valid 300-char rationales + 200-char quotes + 260-char anchor_file.
    long_file = "a/" * 120 + "f.py"
    huge_sinks = [
        {
            "yasa_kind": "FuncCallTaintSink",
            "fsig": f"pkg.mod.fn_{i}",
            "args": [0],
            "cwe_tag": "CWE-918:SSRF",
            "rationale": "中" * 295,
            "anchor_file": long_file,
            "anchor_line": 10,
            "anchor_symbol_or_quote": "中" * 195,
        }
        for i in range(30)
    ]
    huge_sources = [
        {
            "yasa_kind": "TaintSource",
            "path": f"req.s_{i}",
            "scope_file": long_file,
            "scope_func": "handler_fn",
            "cwe_tag": None,
            "rationale": "中" * 295,
            "anchor_file": long_file,
            "anchor_line": 10,
            "anchor_symbol_or_quote": "中" * 195,
        }
        for i in range(20)
    ]
    huge_sanitizers = [
        {
            "yasa_kind": "TaintSanitizer",
            "fsig": f"clean_{i}",
            "cwe_tag": None,
            "rationale": "中" * 295,
            "anchor_file": long_file,
            "anchor_line": 10,
            "anchor_symbol_or_quote": "中" * 195,
        }
        for i in range(10)
    ]
    oversized = _valid_payload(
        sources=huge_sources, sinks=huge_sinks, sanitizers=huge_sanitizers, entrypoints=[]
    )
    assert len(json.dumps(oversized).encode("utf-8")) > MAX_OVERLAY_BYTES
    with pytest.raises(ValidationError):
        RuleOverlay.model_validate(oversized, strict=True)


def test_serialize_redacts_and_fails_closed_without_echoing_secrets() -> None:
    secret = "sk-live-secret-1234567890"
    p = _valid_payload()
    p["sinks"] = [
        {
            **p["sinks"][0],  # type: ignore[index]
            "rationale": f"Wrapper uses token {secret} in bridge call",
        }
    ]
    overlay = RuleOverlay.model_validate(p, strict=True)
    serialized = serialize_rule_overlay(overlay, extra_secrets=[secret])
    assert secret not in serialized
    assert "[REDACTED]" in serialized

    # Verify ValidationError hides sensitive input
    bad = _valid_payload(unknown_secret_field=secret)
    with pytest.raises(ValidationError) as exc_info:
        RuleOverlay.model_validate(bad, strict=True)
    assert secret not in str(exc_info.value)

    # Verify RedactionError propagates fail-closed
    from yasasa.security import Redactor

    orig = Redactor.json_text
    Redactor.json_text = lambda self, val: (_ for _ in ()).throw(RedactionError("boom"))  # type: ignore[method-assign]
    try:
        with pytest.raises(RedactionError):
            serialize_rule_overlay(overlay)
    finally:
        Redactor.json_text = orig  # type: ignore[method-assign]


def test_rule_overlay_schemas_is_pure_leaf_module(tmp_path: Path) -> None:
    blocked = (
        "yasasa.cli",
        "yasasa.config",
        "yasasa.runner",
        "yasasa.pipeline",
        "yasasa.gateway",
        "yasasa.tools",
        "yasasa.agent",
        "yasasa.slicer",
        "yasasa.artifacts",
        "yasasa.languages",
        "yasasa.eval",
        "yasasa.rsi",
        "httpx",
        "typer",
        "yaml",
        "sqlite3",
        "subprocess",
    )
    script = f"""
import importlib.abc, sys
class _Block(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        for p in {blocked!r}:
            if fullname == p or fullname.startswith(p + "."):
                raise ImportError(f"Blocked import: {{fullname}}")
        return None
sys.meta_path.insert(0, _Block())
from yasasa.recon.schemas import RuleOverlay, RuleOverlaySummary, serialize_rule_overlay
assert RuleOverlaySummary(status="OFF").status == "OFF"
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"


def test_rule_overlay_models_sanity() -> None:
    s = OverlaySourceRule(
        path="req.headers",
        rationale="Reads untrusted caller headers",
        anchor_file="app.py",
        anchor_line=1,
        anchor_symbol_or_quote="req.headers",
    )
    k = OverlaySinkRule(
        fsig="httpx.Client.get",
        args=[0],
        cwe_tag="CWE-918:SSRF",
        rationale="Performs outbound HTTP GET request",
        anchor_file="app.py",
        anchor_line=2,
        anchor_symbol_or_quote="client.get",
    )
    san = OverlaySanitizerRule(
        fsig="safe_url",
        rationale="Allowlists permitted destination hostnames",
        anchor_file="app.py",
        anchor_line=3,
        anchor_symbol_or_quote="def safe_url",
    )
    ep = OverlayEntrypointRule(
        kind="HTTP",
        file_path="app.py",
        func_name="handle",
        rationale="Exposed HTTP route handler function",
        anchor_file="app.py",
        anchor_line=4,
        anchor_symbol_or_quote="def handle",
    )
    assert (s.yasa_kind, k.yasa_kind, san.yasa_kind, ep.kind) == (
        "TaintSource",
        "FuncCallTaintSink",
        "TaintSanitizer",
        "HTTP",
    )
    assert RuleOverlaySummary(status="APPLIED", sinks_count=1).sinks_count == 1
