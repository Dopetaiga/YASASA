"""Tests for versioned mutable rule and playbook artifacts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from yasasa.artifacts import (
    DEFAULT_PLAYBOOK_RELATIVE_PATHS,
    DEFAULT_RULE_RELATIVE_PATH,
    ArtifactValidationError,
    load_playbooks,
    load_rule_bundle,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_load_default_mvp_rule_bundle() -> None:
    bundle = load_rule_bundle([DEFAULT_RULE_RELATIVE_PATH], base_dir=REPO_ROOT)

    assert bundle.manifest.rule_files == [str(DEFAULT_RULE_RELATIVE_PATH)]
    assert len(bundle.manifest.rule_bundle_hash) == 64
    assert len(bundle.merged_rules) == 1

    entry = bundle.merged_rules[0]
    assert entry["checkerIds"] == ["taint_flow_python_input"]
    sink_attrs = {item["attribute"] for item in entry["sinks"]["FuncCallTaintSink"]}
    assert "CWE-78:CommandInjection" in sink_attrs
    assert "CWE-22:PathTraversal" in sink_attrs
    assert "CWE-918:SSRF" in sink_attrs
    assert entry["sanitizers"]["TaintSanitizer"]

    # Deterministic across repeated loads
    again = load_rule_bundle([DEFAULT_RULE_RELATIVE_PATH], base_dir=REPO_ROOT)
    assert again.manifest.rule_bundle_hash == bundle.manifest.rule_bundle_hash


def test_merge_multiple_rule_files_and_deduplicate(tmp_path: Path) -> None:
    extra_rule = tmp_path / "custom_rule.json"
    extra_rule.write_text(
        json.dumps(
            {
                "checkerIds": ["taint_flow_python_input"],
                "sinks": {
                    "FuncCallTaintSink": [
                        {
                            "fsig": "os.system",
                            "args": [0],
                            "attribute": "CWE-78:CommandInjection",
                        },
                        {
                            "fsig": "myapp.exec_cmd",
                            "args": [0],
                            "attribute": "CWE-78:CommandInjection",
                        },
                    ]
                },
                "entrypoints": [
                    {
                        "functionName": "call_tool",
                        "attribute": "MCPTool",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    base_bundle = load_rule_bundle([DEFAULT_RULE_RELATIVE_PATH], base_dir=REPO_ROOT)
    merged = load_rule_bundle([DEFAULT_RULE_RELATIVE_PATH, extra_rule], base_dir=REPO_ROOT)

    assert merged.manifest.rule_bundle_hash != base_bundle.manifest.rule_bundle_hash
    sinks = merged.merged_rules[0]["sinks"]["FuncCallTaintSink"]
    assert any(item["fsig"] == "myapp.exec_cmd" for item in sinks)
    assert merged.merged_rules[0]["entrypoints"] == [
        {"functionName": "call_tool", "attribute": "MCPTool"}
    ]
    # Serialized merged bundle is valid JSON
    assert isinstance(json.loads(merged.to_json()), list)


def test_rule_bundle_rejects_invalid_json(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not valid json", encoding="utf-8")

    with pytest.raises(ArtifactValidationError) as exc_info:
        load_rule_bundle([broken])

    assert str(broken) in str(exc_info.value)
    assert "Invalid JSON" in str(exc_info.value)


def test_rule_bundle_rejects_missing_checker_ids(tmp_path: Path) -> None:
    missing = tmp_path / "no_checker.json"
    missing.write_text(json.dumps([{"sinks": {"TaintSink": []}}]), encoding="utf-8")

    with pytest.raises(ArtifactValidationError) as exc_info:
        load_rule_bundle([missing])

    assert str(missing) in str(exc_info.value)
    assert "checkerIds" in str(exc_info.value)


def test_load_default_playbooks_and_hash_sensitivity(tmp_path: Path) -> None:
    bundle = load_playbooks(DEFAULT_PLAYBOOK_RELATIVE_PATHS, base_dir=REPO_ROOT)

    assert set(bundle.texts) == {"prefilter", "critic"}
    assert set(bundle.hashes) == {"prefilter", "critic"}
    assert all(len(digest) == 64 for digest in bundle.hashes.values())

    # Defensive constraints and 5 falsification dimensions present in critic playbook
    critic_text = bundle.texts["critic"]
    assert "先证伪" in critic_text
    assert "严禁生成" in critic_text
    assert "2~4 条" in critic_text

    # Editing playbook changes its hash
    modified_critic = tmp_path / "critic_v2.md"
    modified_critic.write_text(critic_text + "\n# revised\n", encoding="utf-8")
    revised = load_playbooks(
        {
            "prefilter": REPO_ROOT / DEFAULT_PLAYBOOK_RELATIVE_PATHS["prefilter"],
            "critic": modified_critic,
        }
    )
    assert revised.hashes["prefilter"] == bundle.hashes["prefilter"]
    assert revised.hashes["critic"] != bundle.hashes["critic"]


def test_load_playbooks_rejects_missing_or_empty(tmp_path: Path) -> None:
    empty_pb = tmp_path / "empty.md"
    empty_pb.write_text("   \n", encoding="utf-8")

    with pytest.raises(ArtifactValidationError, match="empty"):
        load_playbooks({"critic": empty_pb})

    with pytest.raises(ArtifactValidationError, match="not found"):
        load_playbooks({"critic": tmp_path / "missing.md"})


def test_default_jsts_and_updated_python_rule_bundles() -> None:
    from yasasa.artifacts import default_rule_path_for_language

    js_bundle = load_rule_bundle([default_rule_path_for_language("javascript")], base_dir=REPO_ROOT)
    assert js_bundle.merged_rules[0]["checkerIds"] == ["taint_flow_js_input"]
    js_sinks = {item["fsig"] for item in js_bundle.merged_rules[0]["sinks"]["FuncCallTaintSink"]}
    assert {"child_process.exec", "fs.readFileSync", "fetch", "axios.get"}.issubset(js_sinks)

    py_bundle = load_rule_bundle([default_rule_path_for_language("python")], base_dir=REPO_ROOT)
    py_sinks = {
        item["fsig"]: item for item in py_bundle.merged_rules[0]["sinks"]["FuncCallTaintSink"]
    }
    expected_httpx2 = {
        "httpx2.get": [0],
        "httpx2.post": [0],
        "httpx2.request": [1],
        "httpx2.Client.get": [0],
        "httpx2.Client.post": [0],
        "httpx2.Client.request": [1],
        "httpx2.AsyncClient.get": [0],
        "httpx2.AsyncClient.post": [0],
        "httpx2.AsyncClient.request": [1],
    }
    assert {
        "urllib3.PoolManager.request",
        "urllib3.request",
        "aiohttp.ClientSession.get",
        "aiohttp.ClientSession.request",
        *expected_httpx2.keys(),
    }.issubset(py_sinks)
    for fsig, expected_args in expected_httpx2.items():
        assert py_sinks[fsig]["args"] == expected_args
        assert py_sinks[fsig]["attribute"] == "CWE-918:SSRF"
