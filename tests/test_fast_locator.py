"""Tests for FastCodeLocator (locate_code_context) depth=1, trust domain, re-slicing & cache."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from yasasa.config import Endpoint, Settings
from yasasa.gateway import CacheContext, TieredModelGateway
from yasasa.models import NormalizedFinding, TraceHop
from yasasa.pipeline.agent_critic import BoundedCriticAgent
from yasasa.pipeline.verifier import EvidenceVerifier
from yasasa.runner import create_staging_view
from yasasa.security import RedactionError
from yasasa.tools import FastCodeLocator, StagingFileSandbox, get_openai_tool_schemas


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


def test_locator_failures_report_actual_turns_and_settlements(tmp_path):
    from yasasa.gateway import BudgetExceededError
    from yasasa.runtime_diagnostics import DiagnosticsCollector, capture, scope

    ep = Endpoint(base_url="http://localhost/v1", model="fast")
    settings = Settings(fast=[ep], cache_path=tmp_path / "gw.db", max_llm_calls=3)
    requests = 0

    def handler(req):
        nonlocal requests
        requests += 1
        if requests == 2:
            raise httpx.ReadTimeout("private")
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "no submission"}}],
                "usage": {"total_tokens": 10},
            },
        )

    data = DiagnosticsCollector("audit")
    with (
        capture(data),
        scope("session"),
        TieredModelGateway(settings, transport=httpx.MockTransport(handler), max_retries=0) as gw,
    ):
        loc = FastCodeLocator(gw, StagingFileSandbox(tmp_path, []))
        result = loc.locate({"question": "sample"}, parent_trust_domain=("http", "elsewhere", 80))
        assert result.degraded and not result.used_fallback_or_mixed and not result.truncated
        assert (
            result.failure_class == "NO_SAME_DOMAIN"
            and result.requests == result.attempted_turns == 0
        )
        args = dict(arguments={"question": "sample"}, parent_trust_domain=("http", "localhost", 80))
        failed = loc.locate(**args)
        assert failed.failure_class == "TIMEOUT" and failed.attempted_turns == failed.requests == 2
        assert failed.usage_status == "mixed" and failed.total_tokens == gw.budget.settled_tokens
        assert not json.loads(failed.observation_json)["coverage"]["truncated"]
        with pytest.raises(BudgetExceededError):
            loc.locate(**args)
        budget = data.records["locators"][-1]
        assert budget.requests == 1 and budget.total_tokens == 10 and budget.attempted_turns == 2
        assert budget.terminated_reason == "BUDGET_EXCEEDED"
        assert len(data.records["requests"]) == 3


@pytest.mark.parametrize("with_target", [False, True])
def test_locator_serializes_expanded_fields_and_counts_fallback(tmp_path, monkeypatch, with_target):
    primary = Endpoint(base_url="http://localhost/v1", model="p")
    backup = Endpoint(base_url="http://localhost/v2", model="q")
    settings = Settings(fast=[primary, backup], cache_path=tmp_path / "a.db")
    (tmp_path / "a.py").write_text("line\n" * 41)
    targets = (
        [dict(path="a.py", start_line=1, end_line=41, role="context", reason="fixed")]
        if with_target
        else []
    )

    def handler(req):
        if json.loads(req.content)["model"] == "p":
            return httpx.Response(500)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": json.dumps({"targets": targets, "summary": "EXPAND"})}}
                ]
            },
        )

    with TieredModelGateway(settings, transport=httpx.MockTransport(handler), max_retries=0) as gw:
        redact = gw.redact_text
        monkeypatch.setattr(
            gw,
            "redact_text",
            lambda text, **kw: redact(text, **kw).replace("EXPAND", '"\\' * 3000),
        )
        loc = FastCodeLocator(gw, StagingFileSandbox(tmp_path, ["a.py"]))
        result = loc.locate(dict(question="sample"), parent_trust_domain=("http", "localhost", 80))
    assert result.used_fallback_or_mixed and result.requests == 2 and result.attempted_turns == 1
    assert result.terminated_reason == "SUBMITTED" and not result.degraded
    assert result.status_code == "TRUNCATED" and result.truncated
    assert "ENVELOPE_LIMIT" in result.reasons and ("LINE_LIMIT" in result.reasons) == with_target
    assert len(result.observation_json) <= 4000
    assert json.loads(result.observation_json)["coverage"]["truncated"]


def test_locator_sends_persona_final_step_hint_without_duplicate_user(tmp_path: Path) -> None:
    repo = _make_multifile_ts_repo(tmp_path)
    seen_messages: list[list[dict[str, Any]]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        seen_messages.append(body["messages"])
        if len(seen_messages) == 1:
            return _tool_reply(
                [
                    {
                        "id": "r1",
                        "type": "function",
                        "function": {
                            "name": "list_repo_files",
                            "arguments": "{}",
                        },
                    }
                ]
            )
        assert body["tool_choice"] == {"type": "function", "function": {"name": "submit_locations"}}
        return _tool_reply(
            [
                {
                    "id": "s_final",
                    "type": "function",
                    "function": {
                        "name": "submit_locations",
                        "arguments": json.dumps(
                            {
                                "targets": [
                                    {
                                        "path": "src/storage.ts",
                                        "start_line": 3,
                                        "end_line": 6,
                                        "role": "sink",
                                        "reason": "Reads asset from validated path",
                                    }
                                ],
                                "summary": "Located readAsset in src/storage.ts.",
                            }
                        ),
                    },
                }
            ]
        )

    settings = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-fast")],
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "hint.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings, transport=httpx.MockTransport(handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = FastCodeLocator(gw, sandbox, max_steps=2).locate(
            {"question": "Locate readAsset sink"},
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )

    assert res.ok is True
    assert res.terminated_reason == "SUBMITTED"
    assert res.attempted_turns == 2
    assert [m["role"] for m in seen_messages[1]] == ["user", "assistant", "tool", "user"]
    hint = seen_messages[1][-1]["content"]
    assert "read-only tools are no longer available" in hint
    assert "submit_locations" in hint
    assert "empty `targets` list" in hint
    assert "<=400 chars" in hint
    assert "<=240 chars" in hint


def test_locator_clamps_verbose_prose_after_redaction_and_reports_invalid_schema(
    tmp_path: Path,
) -> None:
    repo = _make_multifile_ts_repo(tmp_path)
    secret_prefix = "sk-" + ("A" * 24)
    # Place secret directly across char 400 / 240 boundary so pre-redaction truncation would leak
    verbose_summary = ("s" * 389) + " " + secret_prefix + ("t" * 40)
    verbose_reason = ("r" * 234) + " " + secret_prefix + ("u" * 30)
    seen_schema: list[dict[str, Any]] = []

    def clamp_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        submit = next(t for t in body["tools"] if t["function"]["name"] == "submit_locations")
        seen_schema.append(submit["function"]["parameters"])
        return _tool_reply(
            [
                {
                    "id": "s_verbose",
                    "type": "function",
                    "function": {
                        "name": "submit_locations",
                        "arguments": json.dumps(
                            {
                                "targets": [
                                    {
                                        "path": "src/storage.ts",
                                        "start_line": 3,
                                        "end_line": 6,
                                        "role": "sink",
                                        "reason": verbose_reason,
                                    }
                                ],
                                "summary": verbose_summary,
                            }
                        ),
                    },
                }
            ]
        )

    settings = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-fast")],
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        cache_path=tmp_path / "clamp.db",
    )
    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings, transport=httpx.MockTransport(clamp_handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = FastCodeLocator(gw, sandbox, max_steps=1).locate(
            {"question": "Locate readAsset sink"},
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )

    # Advertised JSON schema preserves strict nominal bounds
    assert seen_schema[0]["properties"]["summary"]["maxLength"] == 400
    assert seen_schema[0]["$defs"]["LocatorTarget"]["properties"]["reason"]["maxLength"] == 240
    assert res.ok is True
    assert res.terminated_reason == "SUBMITTED"
    assert res.truncated is False
    obs = json.loads(res.observation_json)
    assert len(obs["summary"]) <= 400
    assert len(obs["snippets"][0]["reason"]) <= 240
    assert secret_prefix not in res.observation_json
    assert "sk-AAAA" not in res.observation_json

    # Structural schema error on final step (e.g. extra field / invalid role) still fails cleanly
    # and surfaces safe INVALID_SCHEMA detail in observation_json
    extra_secret = "sk-extra-field-secret-999999"

    def invalid_handler(_req: httpx.Request) -> httpx.Response:
        return _tool_reply(
            [
                {
                    "id": "s_bad",
                    "type": "function",
                    "function": {
                        "name": "submit_locations",
                        "arguments": json.dumps(
                            {
                                "targets": [
                                    {
                                        "path": "src/storage.ts",
                                        "start_line": 3,
                                        "end_line": 6,
                                        "role": "invalid_role",
                                        "reason": "Bad role",
                                    }
                                ],
                                "summary": "Bad submission",
                                "unexpected": extra_secret,
                            }
                        ),
                    },
                }
            ]
        )

    with (
        create_staging_view(repo, allowed_extensions=frozenset({".ts"})) as staging,
        TieredModelGateway(
            settings, transport=httpx.MockTransport(invalid_handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res_bad = FastCodeLocator(gw, sandbox, max_steps=1).locate(
            {"question": "Locate readAsset sink"},
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )

    assert res_bad.ok is False
    assert res_bad.status_code == "LOCATOR_UNAVAILABLE"
    assert res_bad.terminated_reason == "MAX_STEPS_EXCEEDED"
    assert res_bad.failure_class == "MAX_STEPS"
    obs_bad = json.loads(res_bad.observation_json)
    assert obs_bad["error_code"] == "INVALID_SCHEMA"
    assert "targets.0.role:literal_error" in obs_bad["detail"]
    assert "unexpected:extra_forbidden" in obs_bad["detail"]
    assert extra_secret not in res_bad.observation_json


def test_locator_reslice_preserves_code_with_file_path_aware_redaction(tmp_path: Path) -> None:
    repo = tmp_path / "py_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "auth.py").write_text(
        "def parse(header_value: str) -> str:\n    token = header_value\n    return token\n",
        encoding="utf-8",
    )
    settings = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="fast-m")],
        cache_path=tmp_path / "cache.db",
    )

    def handler(_req: httpx.Request) -> httpx.Response:
        return _tool_reply(
            [
                {
                    "id": "sub_ok",
                    "type": "function",
                    "function": {
                        "name": "submit_locations",
                        "arguments": json.dumps(
                            {
                                "targets": [
                                    {
                                        "path": "app/auth.py",
                                        "start_line": 1,
                                        "end_line": 3,
                                        "role": "context",
                                        "reason": "Token assignment",
                                    }
                                ],
                                "summary": "Found token assignment",
                            }
                        ),
                    },
                }
            ]
        )

    with (
        create_staging_view(repo, allowed_extensions=frozenset({".py"})) as staging,
        TieredModelGateway(
            settings, transport=httpx.MockTransport(handler), sleep=lambda _: None
        ) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = FastCodeLocator(gw, sandbox, max_steps=1).locate(
            {"question": "Locate token assignment"},
            parent_trust_domain=("http", "127.0.0.1", 3425),
        )

    assert res.ok is True
    payload = json.loads(res.observation_json)
    assert "token = header_value" in payload["snippets"][0]["code"]
