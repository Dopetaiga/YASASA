"""Tests for BoundedCriticAgent multi-step read-only investigation loop (Tasks 4.1-4.2)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from yasasa.config import Endpoint, Settings
from yasasa.gateway import CacheContext, TieredModelGateway
from yasasa.models import NormalizedFinding, TraceHop, compute_finding_id
from yasasa.pipeline import BoundedCriticAgent, EvidenceVerifier
from yasasa.runner import create_staging_view
from yasasa.tools import StagingFileSandbox


def _make_custom_sink_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "custom_runtime.py").write_text(
        "import os\n\ndef shell_exec_tool(cmd: str) -> int:\n    return os.system(cmd)\n",
        encoding="utf-8",
    )
    (repo / "app" / "helper.py").write_text(
        "from custom_runtime import shell_exec_tool\n\n"
        "def run_custom(cmd: str) -> int:\n"
        "    return shell_exec_tool('echo ' + cmd)\n",
        encoding="utf-8",
    )
    (repo / ".env").write_text("SECRET=sk-never-read-123456\n", encoding="utf-8")
    return repo


def _sample_finding() -> NormalizedFinding:
    return NormalizedFinding(
        finding_id=compute_finding_id(
            "app/helper.py", "run_custom", "app/helper.py", 4, "CWE-78:CommandInjection"
        ),
        checker_id="taint_flow_python_input",
        rule_name="CWE-78:CommandInjection",
        sink_rule="shell_exec_tool",
        cwe_tag="CWE-78:CommandInjection",
        entrypoint_file="app/helper.py",
        entrypoint_func="run_custom",
        entrypoint_attr="HTTP",
        sink_file="app/helper.py",
        sink_line=4,
        hops=[
            TraceHop(
                file_path="app/helper.py",
                start_line=4,
                end_line=4,
                snippet="return shell_exec_tool('echo ' + cmd)",
                role="SINK",
            )
        ],
    )


def test_agent_resolves_cross_file_sink_verifies_and_caches_trace(tmp_path: Path) -> None:
    repo = _make_custom_sink_repo(tmp_path)
    turns = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turns
        turns += 1
        body = json.loads(req.content)
        if turns == 1:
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
                                        "id": "call_sym",
                                        "type": "function",
                                        "function": {
                                            "name": "read_symbol_definition",
                                            "arguments": json.dumps(
                                                {
                                                    "symbol": "shell_exec_tool",
                                                    "file_path": "app/helper.py",
                                                }
                                            ),
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
                },
            )
        # Verify observation from custom_runtime.py reached turn 2
        tool_msgs = [m for m in body["messages"] if m.get("role") == "tool"]
        assert len(tool_msgs) == 1
        assert "os.system(cmd)" in tool_msgs[0]["content"]

        verdict_args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.96,
            "falsification_summary": "Verified custom_runtime.shell_exec_tool invokes os.system.",
            "evidence": [
                {
                    "file_path": "app/helper.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "shell_exec_tool",
                    "reason": "Untrusted cmd passed into custom wrapper",
                },
                {
                    "file_path": "custom_runtime.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "os.system(cmd)",
                    "reason": "Custom wrapper executes shell command directly",
                },
            ],
            "checklist": [
                {
                    "question": "Is run_custom reachable by untrusted callers?",
                    "file_path": "app/helper.py",
                    "line": 3,
                    "expected_if_vulnerable": "YES",
                }
            ],
            "remediation_suggestion": "Replace os.system with subprocess.run list and allowlist.",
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
                                    "id": "call_submit",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": json.dumps(verdict_args),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 60, "total_tokens": 160},
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="sol")],
        cache_path=tmp_path / "cache" / "agent.db",
        critic_max_steps=4,
    )
    finding = _sample_finding()
    with (
        create_staging_view(repo) as staging,
        TieredModelGateway(settings, transport=httpx.MockTransport(handler)) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        agent = BoundedCriticAgent(gw, EvidenceVerifier(), max_steps=4)
        ctx = CacheContext(
            staging.repo_fingerprint,
            "rule-h",
            finding.finding_id,
            "CRITIC_AGENT",
            "pb",
            "1.1",
        )

        out1 = agent.investigate(
            finding=finding, prompt="Investigate", sandbox=sandbox, cache_context=ctx
        )
        assert out1.verdict.status == "HIGH_CONFIDENCE"
        assert out1.verdict.verification_status == "PASSED"
        assert out1.verdict.hallucination_rejected is False
        assert out1.verdict.cache_hit is False
        assert len(out1.verdict.evidence) == 2
        assert all(ev.verified for ev in out1.verdict.evidence)
        assert [s.tool_name for s in out1.verdict.investigation_trace] == [
            "read_symbol_definition",
            "submit_verdict",
        ]
        # Trace must be metadata-only (no raw source code!)
        assert "os.system" not in json.dumps(
            [s.model_dump() for s in out1.verdict.investigation_trace]
        )
        assert turns == 2

        # Second call hits session cache and restores trace + re-verifies citations with 0 new HTTP!
        out2 = agent.investigate(
            finding=finding, prompt="Investigate", sandbox=sandbox, cache_context=ctx
        )
        assert out2.verdict.cache_hit is True
        assert out2.verdict.status == "HIGH_CONFIDENCE"
        assert len(out2.verdict.investigation_trace) == 2
        assert turns == 2


def test_agent_max_steps_exhaustion_downgrades_to_needs_review(tmp_path: Path) -> None:
    repo = _make_custom_sink_repo(tmp_path)
    seen_choices: list[object] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        seen_choices.append(body.get("tool_choice"))
        # Always refuses to submit valid verdict
        if body.get("tool_choice") == "auto":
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
                                        "id": f"c_{len(seen_choices)}",
                                        "type": "function",
                                        "function": {
                                            "name": "list_repo_files",
                                            "arguments": "{}",
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"role": "assistant", "content": "not valid json"},
                        "finish_reason": "stop",
                    }
                ]
            },
        )

    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="sol")],
        cache_path=tmp_path / "cache" / "exhaust.db",
        critic_max_steps=2,
    )
    finding = _sample_finding()
    with (
        create_staging_view(repo) as staging,
        TieredModelGateway(settings, transport=httpx.MockTransport(handler)) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        agent = BoundedCriticAgent(gw, EvidenceVerifier(), max_steps=2)
        ctx = CacheContext(
            staging.repo_fingerprint,
            "rule-h",
            finding.finding_id,
            "CRITIC_AGENT",
            "pb",
            "1.1",
        )
        out = agent.investigate(
            finding=finding, prompt="Investigate", sandbox=sandbox, cache_context=ctx
        )
        assert out.verdict.status == "NEEDS_REVIEW_UNVERIFIED"
        assert "critic_max_steps" in (out.verdict.error_reason or "")
        # Final step forced tool_choice to submit_verdict!
        assert seen_choices == [
            "auto",
            {"type": "function", "function": {"name": "submit_verdict"}},
        ]
        assert len(out.verdict.investigation_trace) == 1


def test_check_verdict_substance_relaxed_boundaries_and_agent_stub_repair(
    tmp_path: Path,
) -> None:
    import sqlite3

    from yasasa.pipeline.verifier import VERIFIER_VERSION, check_verdict_substance

    assert VERIFIER_VERSION == "verifier_v2"
    # Hard placeholders rejected across all statuses
    assert check_verdict_substance("placeholder", "Use allowlist.", status="HIGH_CONFIDENCE")
    assert check_verdict_substance(
        "Valid trace confirmed.", "placeholder summary", status="FALSE_POSITIVE"
    )
    assert check_verdict_substance("......", "Use allowlist.", status="FALSE_POSITIVE")
    assert check_verdict_substance("待定", "Use allowlist.", status="HIGH_CONFIDENCE")
    # Empty-ish N/A/none allowed for FALSE_POSITIVE remediation, rejected for HIGH_CONFIDENCE
    assert (
        check_verdict_substance("参数经白名单校验，属误报。", "N/A", status="FALSE_POSITIVE") == []
    )
    assert (
        check_verdict_substance("参数经白名单校验，属误报。", "无", status="FALSE_POSITIVE") == []
    )
    assert check_verdict_substance("Direct sink.", "N/A", status="HIGH_CONFIDENCE")
    # Legit short summaries & SQL "placeholders (?)" MUST pass!
    assert (
        check_verdict_substance(
            "Direct sink reached.",
            "Use parameterized SQL placeholders (?) instead of concatenation.",
            status="HIGH_CONFIDENCE",
        )
        == []
    )

    # Agent mode: step 1 submits placeholder -> STUB_SUMMARY_REJECTED -> step 2 fixes it
    # -> PASSED with hallucination_rejected=False (NOT polluted!) and cached!
    repo = _make_custom_sink_repo(tmp_path)
    calls = 0

    def repair_handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        summary = "placeholder" if calls == 1 else "Confirmed shell_exec_tool runs os.system."
        remediation = (
            "placeholder"
            if calls == 1
            else "Use subprocess.run([...], shell=False) with an allowlist."
        )
        args = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.9,
            "falsification_summary": summary,
            "remediation_suggestion": remediation,
            "evidence": [
                {
                    "file_path": "app/helper.py",
                    "start_line": 4,
                    "end_line": 4,
                    "symbol_or_quote": "shell_exec_tool",
                    "reason": "Direct call to custom sink",
                }
            ],
            "checklist": [
                {
                    "question": "Verify untrusted input reaches cmd?",
                    "file_path": "app/helper.py",
                    "line": 4,
                    "expected_if_vulnerable": "YES",
                }
            ],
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
                                    "id": f"sub_{calls}",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_verdict",
                                        "arguments": json.dumps(args),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
            },
        )

    cache_db = tmp_path / "cache" / "stub_repair.db"
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="sol")],
        cache_path=cache_db,
        critic_max_steps=3,
    )
    finding = _sample_finding()
    with (
        create_staging_view(repo) as staging,
        TieredModelGateway(settings, transport=httpx.MockTransport(repair_handler)) as gw,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        agent = BoundedCriticAgent(gw, EvidenceVerifier(), max_steps=3)
        ctx = CacheContext(
            staging.repo_fingerprint, "rule-h", finding.finding_id, "CRITIC_AGENT", "pb", "1.2"
        )
        out = agent.investigate(
            finding=finding, prompt="Investigate", sandbox=sandbox, cache_context=ctx
        )
    assert out.verdict.status == "HIGH_CONFIDENCE"
    assert out.verdict.verification_status == "PASSED"
    assert out.verdict.hallucination_rejected is False
    assert out.verdict.investigation_trace[0].status_code == "STUB_SUMMARY_REJECTED"
    assert out.verdict.investigation_trace[1].status_code == "OK"

    # Tail-step persistent placeholder -> VERIFIER_FAILED, NOT cached!
    fail_db = tmp_path / "cache" / "stub_fail.db"
    settings2 = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="sol")],
        cache_path=fail_db,
        critic_max_steps=1,
    )
    calls = 0
    with (
        create_staging_view(repo) as staging,
        TieredModelGateway(settings2, transport=httpx.MockTransport(repair_handler)) as gw2,
    ):
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        agent2 = BoundedCriticAgent(gw2, EvidenceVerifier(), max_steps=1)
        ctx2 = CacheContext(
            staging.repo_fingerprint, "rule-h", finding.finding_id, "CRITIC_AGENT", "pb", "1.2"
        )
        out2 = agent2.investigate(
            finding=finding, prompt="Investigate", sandbox=sandbox, cache_context=ctx2
        )
    assert out2.verdict.status == "NEEDS_REVIEW_UNVERIFIED"
    assert out2.verdict.verification_status == "FAILED"
    assert out2.verdict.hallucination_rejected is False
    if fail_db.exists():
        with sqlite3.connect(fail_db) as db:
            assert db.execute("SELECT count(*) FROM gateway_cache").fetchone()[0] == 0


def test_session_strict_line_range_roundtrip():
    import pytest
    from pydantic import ValidationError

    from yasasa.models import ToolTraceStep
    from yasasa.pipeline.schemas import CachedAgentSession, CriticResponse

    step = ToolTraceStep(
        step_index=1,
        tool_name="read_file_lines",
        ok=True,
        status_code="OK",
        elapsed_ms=0,
        line_range=(3, 7),
    )
    session = CachedAgentSession(
        critic_response=CriticResponse(
            status="FALSE_POSITIVE",
            confidence=1.0,
            falsification_summary="checked",
            remediation_suggestion="none",
        ),
        investigation_trace=[step],
    )
    assert CachedAgentSession.model_validate_json(session.model_dump_json(), strict=True) == session
    raw = step.model_dump()
    assert ToolTraceStep.model_validate(raw, strict=True) == step
    assert ToolTraceStep.model_validate(dict(raw, line_range="L3-L7"), strict=True) == step
    for value in ([3, 7], "L3-L7"):
        with pytest.raises(ValidationError):
            ToolTraceStep.model_validate(dict(raw, line_range=value), strict=True, context="report")
    assert (
        ToolTraceStep.model_validate_json(
            json.dumps(dict(raw, line_range=None)), strict=True
        ).line_range
        is None
    )
    for value in ([7, 3], [3], [True, 7], [0, 7], ["3", 7], "3-7"):
        with pytest.raises(ValidationError):
            ToolTraceStep.model_validate_json(json.dumps(dict(raw, line_range=value)), strict=True)


def test_session_reopen_verifier_history_limits_and_timing(tmp_path, monkeypatch):
    import time

    import pytest

    from yasasa.runtime_diagnostics import DiagnosticsCollector, capture
    from yasasa.tools import ToolDispatcher

    finding = _sample_finding()
    ctx = CacheContext("r", "h", finding.finding_id, "CRITIC_AGENT", "pb", "1")
    sandbox = StagingFileSandbox(tmp_path, ["a.py"])
    (tmp_path / "a.py").write_text("a\nb\nc\nd\ne\nf\ng\n")
    ep = Endpoint(base_url="http://localhost/v1", model="mock")
    settings = Settings(
        cache_path=tmp_path / "a.db", strong=[ep], fast=[ep], max_output_tokens=1024
    )
    now = 0
    monkeypatch.setattr(time, "monotonic_ns", lambda: now)
    original = ToolDispatcher.execute_readonly

    def timed(*args, **kwargs):
        nonlocal now
        now += 50_000_000
        return original(*args, **kwargs)

    monkeypatch.setattr(ToolDispatcher, "execute_readonly", timed)
    verifier = EvidenceVerifier()
    verify = verifier.verify

    def timed_verify(*args, **kwargs):
        nonlocal now
        now += 7_000_000
        return verify(*args, **kwargs)

    monkeypatch.setattr(verifier, "verify", timed_verify)
    verdict = dict(
        status="HIGH_CONFIDENCE",
        confidence=0.9,
        falsification_summary="Checked the full sample.",
        remediation_suggestion="Use a fixed constant.",
        evidence=[
            dict(file_path="a.py", start_line=3, end_line=3, symbol_or_quote="c", reason="sample")
        ],
    )
    calls = iter(
        [
            ("read_file_lines", dict(file_path="a.py", start_line=3, end_line=7)),
            ("submit_verdict", verdict),
        ]
    )

    def handler(req):
        nonlocal now
        now += 50_000_000
        name, args = next(calls)
        assert json.loads(req.content)["max_tokens"] == 1024
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "tool_calls": [
                                {
                                    "id": "private",
                                    "function": {"name": name, "arguments": json.dumps(args)},
                                }
                            ]
                        }
                    }
                ]
            },
        )

    args = dict(finding=finding, prompt="secret prompt", sandbox=sandbox, cache_context=ctx)
    buffer = DiagnosticsCollector("audit")
    with (
        capture(buffer),
        TieredModelGateway(settings, transport=httpx.MockTransport(handler)) as gw,
    ):
        persist = gw.persist_structured_cache

        def delayed(*args):
            nonlocal now
            now += 3_000_000
            persist(*args)

        monkeypatch.setattr(gw, "persist_structured_cache", delayed)
        first = BoundedCriticAgent(gw, verifier, enable_fast_locator=True).investigate(**args)
        assert (first.critic_ms, first.verify_ms, first.readonly_ms, first.llm_ms) == (
            153,
            7,
            50,
            100,
        )
        assert first.verdict.verification_status == "PASSED"
        assert first.verdict.investigation_trace[0].line_range == (3, 7)
    with (
        capture(buffer),
        TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: pytest.fail())) as gw,
    ):
        agent = BoundedCriticAgent(
            gw,
            verifier,
            enable_fast_locator=True,
            max_output_tokens=1024,
            locator_max_output_tokens=1024,
        )
        warm = agent.investigate(**args)
        assert (
            warm.verdict.cache_hit
            and warm.verdict.investigation_trace == first.verdict.investigation_trace
        )
        assert warm.verifier_rejected_once is None and warm.terminated_reason is None
        assert warm.critic_ms == warm.readonly_ms == warm.attempted_turns == 0
        assert gw.budget.settled_tokens == gw.budget.llm_calls_used == 0
        (tmp_path / "a.py").write_text("a\nb\nz\nd\ne\nf\ng\n")
        assert agent.investigate(**args).verdict.verification_status == "FAILED"

        def key():
            return agent._build_cache_key(
                ctx, [dict(role="user", content="sample")], [], locator_active=True
            )[0]

        base = key()
        agent.locator_max_output_tokens = 2048
        assert key() != base
        agent.locator_max_output_tokens = 1024
        agent.max_output_tokens = 2048
        assert key() != base
    data = buffer.build("a" * 16, 185, 180)
    assert len(data.sessions) == 3 and len(data.requests) == 2 and len(data.observations) == 1
    assert data.unattributed_ms == 5 and data.sessions[0].attempted_turns == 2
    assert all(
        raw not in data.model_dump_json()
        for raw in ["secret prompt", "private", "a.py", "Checked the full sample"]
    )
