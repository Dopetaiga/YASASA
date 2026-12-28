"""Tests for FastCodeLocator (locate_code_context) depth=1, trust domain, re-slicing & cache."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from yasa_agent.config import Endpoint, Settings
from yasa_agent.gateway import CacheContext, TieredModelGateway
from yasa_agent.models import NormalizedFinding, TraceHop
from yasa_agent.pipeline.agent_critic import BoundedCriticAgent
from yasa_agent.pipeline.verifier import EvidenceVerifier
from yasa_agent.runner import create_staging_view
from yasa_agent.security import RedactionError
from yasa_agent.tools import FastCodeLocator, StagingFileSandbox, get_openai_tool_schemas


def _make_multifile_ts_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "ts_repo"
    (repo / "src" / "middleware").mkdir(parents=True)
    (repo / "src" / "routes.ts").write_text(
        'import { readAsset } from "./storage";\n'
        "export function handler(req: any) {\n"
        "  return readAsset(req.query.file);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "storage.ts").write_text(
        'import fs from "fs";\n'
        'import { validateAssetPath } from "./middleware/guard";\n'
        "export function readAsset(name: string) {\n"
        "  const safe = validateAssetPath(name);\n"
        '  return fs.readFileSync(safe, "utf8");\n'
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "middleware" / "guard.ts").write_text(
        'import path from "path";\n'
        'const ROOT = "/srv/public";\n'
        "export function validateAssetPath(name: string): string {\n"
        "  const clean = path.basename(name);\n"
        "  return path.resolve(ROOT, clean);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / ".env").write_text("SECRET_TOKEN=sk-secret-do-not-leak-9999\n", encoding="utf-8")
    return repo


def _sample_finding() -> NormalizedFinding:
    return NormalizedFinding(
        finding_id="1122334455667788",
        checker_id="taint_flow_js_input",
        rule_name="taint_flow_js_input",
        cwe_tag="CWE-22:PathTraversal",
        entrypoint_file="src/routes.ts",
        entrypoint_func="handler",
        entrypoint_attr="req.query",
        sink_file="src/storage.ts",
        sink_line=5,
        sink_rule="fs.readFileSync",
        hops=[
            TraceHop(
                file_path="src/storage.ts",
                start_line=5,
                end_line=5,
                snippet='return fs.readFileSync(safe, "utf8");',
                role="SINK",
            )
        ],
    )


def _tool_reply(tool_calls: list[dict[str, Any]], *, p: int = 40, c: int = 20) -> httpx.Response:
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
            "usage": {"prompt_tokens": p, "completion_tokens": c, "total_tokens": p + c},
        },
    )


def test_locator_re_slices_ground_truth_drops_invalid_and_enforces_depth_1(tmp_path: Path) -> None:
    repo = _make_multifile_ts_repo(tmp_path)
    seen_tools: list[list[str]] = []
    turn = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
        body = json.loads(req.content.decode("utf-8"))
        seen_tools.append([t["function"]["name"] for t in body.get("tools", [])])
        if turn == 1:
            return _tool_reply(
                [
                    {
                        "id": "sub1",
                        "type": "function",
                        "function": {
                            "name": "search_code",
                            "arguments": json.dumps({"query": "validateAssetPath"}),
                        },
                    }
                ]
            )
        return _tool_reply(
            [
                {
                    "id": "sub2",
                    "type": "function",
                    "function": {
                        "name": "submit_locations",
                        "arguments": json.dumps(
                            {
                                "targets": [
                                    {
                                        "path": "src/middleware/guard.ts",
                                        "start_line": 3,
                                        "end_line": 6,
                                        "role": "sanitizer",
                                        "reason": "Sanitizes filename with path.basename",
                                    },
                                    {
                                        "path": "src/middleware/guard.ts",
                                        "start_line": 9000,
                                        "end_line": 9010,
                                        "role": "context",
                                        "reason": "Hallucinated out-of-range lines",
                                    },
                                    {
                                        "path": ".env",
                                        "start_line": 1,
                                        "end_line": 1,
                                        "role": "config",
                                        "reason": "Forbidden secret file",
                                    },
                                ],
                                "summary": "Found path.basename sanitizer in middleware/guard.ts.",
                            }
                        ),
                    },
                }
            ]
        )

    settings = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-fast")],
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "cache.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings, transport=httpx.MockTransport(handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        locator = FastCodeLocator(gw, sandbox, max_steps=4)
        res = locator.locate(
            {
                "question": "Where is name validated before fs.readFileSync?",
                "seed_paths": ["src/storage.ts"],
            },
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )

    assert res.ok is True
    assert res.degraded is False
    # Hard depth=1: sub-agent NEVER receives locate_code_context!
    assert "locate_code_context" not in seen_tools[0]
    assert set(seen_tools[0]) == {
        "read_file_lines",
        "read_symbol_definition",
        "find_references",
        "list_repo_files",
        "search_code",
        "submit_locations",
    }
    obs = json.loads(res.observation_json)
    assert obs["coverage"]["dropped_invalid_targets"] == 2
    assert len(obs["snippets"]) == 1
    assert obs["snippets"][0]["path"] == "src/middleware/guard.ts"
    assert "L0003: export function validateAssetPath" in obs["snippets"][0]["code"]
    assert "sk-secret-do-not-leak" not in res.observation_json


def test_locator_cross_tier_trust_domain_isolation_blocks_mismatched_host(tmp_path: Path) -> None:
    repo = _make_multifile_ts_repo(tmp_path)
    http_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return _tool_reply(
            [
                {
                    "id": "s1",
                    "type": "function",
                    "function": {
                        "name": "submit_locations",
                        "arguments": json.dumps({"targets": [], "summary": "none"}),
                    },
                }
            ]
        )

    # fast is on port 9999 while parent strong is on port 3425 -> MUST NOT send HTTP!
    settings_diff = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:9999/v1", model="fast-other")],
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="strong-main")],
        cache_path=tmp_path / "c1.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings_diff, transport=httpx.MockTransport(handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = FastCodeLocator(gw, sandbox).locate(
            {"question": "Find validators"},
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )
    assert http_calls == 0
    assert res.ok is False
    assert res.status_code == "LOCATOR_UNAVAILABLE"
    assert res.degraded is True
    assert json.loads(res.observation_json)["reason"] == "NO_SAME_TRUST_DOMAIN_FAST_ENDPOINT"

    # Same domain at fast[0] when parent strong was pinned at index 1 -> works without IndexError!
    settings_same = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="fast-same")],
        strong=[
            Endpoint(base_url="http://127.0.0.1:3425/v1", model="strong-0"),
            Endpoint(base_url="http://127.0.0.1:3425/v1", model="strong-1"),
        ],
        cache_path=tmp_path / "c2.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings_same, transport=httpx.MockTransport(handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res2 = FastCodeLocator(gw, sandbox).locate(
            {"question": "Find validators"},
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )
    assert http_calls == 1
    assert res2.ok is True


def test_critic_with_locator_budget_propagation_degradation_and_cache_isolation(
    tmp_path: Path,
) -> None:
    repo = _make_multifile_ts_repo(tmp_path)
    finding = _sample_finding()
    cache_ctx = CacheContext(
        repo_fingerprint="rfp1",
        rule_bundle_hash="rbh1",
        finding_id=finding.finding_id,
        stage="CRITIC_AGENT",
        playbook_hash="pb1",
        schema_version="1.2-draft",
    )

    # 1. Disabled by default: tool schema omits locate_code_context
    assert "locate_code_context" not in [
        t["function"]["name"] for t in get_openai_tool_schemas(include_locator=False)
    ]
    assert "locate_code_context" in [
        t["function"]["name"] for t in get_openai_tool_schemas(include_locator=True)
    ]

    # 2. Sub-loop BUDGET_EXCEEDED cleanly terminates parent critic as BUDGET_SKIPPED (no crash!)
    calls = 0

    def budget_handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        # Turn 1 (strong): calls locate_code_context -> Turn 2 (fast) blocked by max_llm_calls=1!
        return _tool_reply(
            [
                {
                    "id": "call_loc",
                    "type": "function",
                    "function": {
                        "name": "locate_code_context",
                        "arguments": json.dumps({"question": "Find path sanitizer"}),
                    },
                }
            ]
        )

    settings_tight = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-fast")],
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        max_llm_calls=1,
        max_total_tokens=50_000,
        enable_fast_locator=True,
        cache_path=tmp_path / "tight.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings_tight, transport=httpx.MockTransport(budget_handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        agent = BoundedCriticAgent(
            gw,
            EvidenceVerifier(),
            max_steps=4,
            enable_fast_locator=True,
            locator_max_steps=3,
        )
        out = agent.investigate(
            finding=finding, prompt="Analyze finding", sandbox=sandbox, cache_context=cache_ctx
        )
    assert calls == 1
    assert out.budget_tripped is True
    assert out.verdict.status == "BUDGET_SKIPPED"

    # 3. RedactionError propagates Fail-Closed out of BoundedCriticAgent (NEVER swallowed!)
    def redaction_bomb_handler(req: httpx.Request) -> httpx.Response:
        return _tool_reply(
            [
                {
                    "id": "sub_v",
                    "type": "function",
                    "function": {
                        "name": "submit_verdict",
                        "arguments": json.dumps(
                            {
                                "status": "FALSE_POSITIVE",
                                "confidence": 0.9,
                                "falsification_summary": "Safe",
                                "remediation_suggestion": "No remediation required.",
                                "evidence": [],
                                "checklist": [],
                            }
                        ),
                    },
                }
            ]
        )

    settings_red = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-fast")],
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "red.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings_red,
            transport=httpx.MockTransport(redaction_bomb_handler),
            sleep=lambda _: None,
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        agent = BoundedCriticAgent(gw, EvidenceVerifier(), max_steps=3)

        def _boom(_text: str) -> str:
            raise RedactionError("simulated redaction failure")

        gw.redact_json_text = _boom  # type: ignore[method-assign]
        with pytest.raises(RedactionError):
            agent.investigate(
                finding=finding, prompt="Analyze finding", sandbox=sandbox, cache_context=cache_ctx
            )
