"""Unit tests for reusable immutable BoundedAgentLoop runtime."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel, ConfigDict

from yasasa.agent import (
    AGENT_LOOP_VERSION,
    AgentLoopConfig,
    AgentToolObservation,
    AgentTraceStep,
    BoundedAgentLoop,
    VerifierResult,
)
from yasasa.config import Endpoint, Settings
from yasasa.gateway import TieredModelGateway
from yasasa.security import RedactionError


class _SampleSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str
    score: int


_READONLY_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "inspect_item",
        "description": "Inspect an item",
        "parameters": {
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"],
        },
    },
}
_TERMINAL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "submit_result",
        "description": "Submit result",
        "parameters": _SampleSubmission.model_json_schema(),
    },
}


def _make_gateway(
    tmp_path: Path, handler, *, max_calls: int = 10, max_tokens: int = 50_000
) -> TieredModelGateway:
    settings = Settings(
        strong=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="mock-strong")],
        max_llm_calls=max_calls,
        max_total_tokens=max_tokens,
        cache_path=tmp_path / "gw.db",
    )
    return TieredModelGateway(
        settings, transport=httpx.MockTransport(handler), sleep=lambda _: None
    )


def _loop_cfg(max_steps: int = 4) -> AgentLoopConfig[_SampleSubmission]:
    return AgentLoopConfig(
        tier="strong",
        max_steps=max_steps,
        readonly_tool_names=frozenset({"inspect_item"}),
        terminal_tool_name="submit_result",
        terminal_schema=_SampleSubmission,
        tools_all=(_READONLY_SCHEMA, _TERMINAL_SCHEMA),
        tools_terminal_only=(_TERMINAL_SCHEMA,),
    )


def _ok_handler(step: int, _cid: str, name: str, args: dict[str, Any]) -> AgentToolObservation:
    return AgentToolObservation(
        observation_json=json.dumps({"ok": True, "key": args.get("key")}),
        trace_step=AgentTraceStep(step_index=step, tool_name=name, ok=True, status_code="OK"),
    )


def test_bounded_loop_readonly_dedup_verifier_repair_and_submit(tmp_path: Path) -> None:
    assert AGENT_LOOP_VERSION == "loop_v3"
    turn = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal turn
        turn += 1
        payload = json.loads(req.content.decode("utf-8"))
        if turn == 1:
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
                                        "id": "c1",
                                        "type": "function",
                                        "function": {
                                            "name": "inspect_item",
                                            "arguments": '{"key":"a"}',
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
                },
            )
        if turn == 2:
            # Duplicate readonly call -> suppressed!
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
                                        "id": "c2",
                                        "type": "function",
                                        "function": {
                                            "name": "inspect_item",
                                            "arguments": '{"key":"a"}',
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 10, "total_tokens": 70},
                },
            )
        if turn == 3:
            # First submit fails verifier
            assert any("DUPLICATE_SUPPRESSED" in str(m.get("content")) for m in payload["messages"])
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
                                            "name": "submit_result",
                                            "arguments": '{"answer":"bad","score":1}',
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 70, "completion_tokens": 15, "total_tokens": 85},
                },
            )
        # Step 4 (last step) forces submit_result tool_choice
        assert payload["tool_choice"] == {"type": "function", "function": {"name": "submit_result"}}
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
                                    "id": "s2",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": '{"answer":"good","score":9}',
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 80, "completion_tokens": 15, "total_tokens": 95},
            },
        )

    def verifier(sub: _SampleSubmission) -> VerifierResult[str]:
        if sub.answer == "good":
            return VerifierResult(passed=True, data="verified", item_count=1)
        return VerifierResult(passed=False, failures=("answer must be good",))

    with _make_gateway(tmp_path, handler) as gw:
        out = BoundedAgentLoop(gw, _loop_cfg(max_steps=4)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
            verifier_hook=verifier,
        )

    assert out.terminated_reason == "SUBMITTED"
    assert out.payload == _SampleSubmission(answer="good", score=9)
    assert out.verifier_rejected_once is True
    assert out.pinned_endpoint_index == 0
    assert any(st.duplicate_suppressed for st in out.trace)
    assert out.usage.total_tokens == 310


def test_bounded_loop_rejects_protocol_violation_and_forbids_readonly_on_last_step(
    tmp_path: Path,
) -> None:
    def mixed_handler(_req: httpx.Request) -> httpx.Response:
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
                                    "id": "a",
                                    "type": "function",
                                    "function": {
                                        "name": "inspect_item",
                                        "arguments": '{"key":"x"}',
                                    },
                                },
                                {
                                    "id": "b",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": '{"answer":"ok","score":1}',
                                    },
                                },
                            ],
                        }
                    }
                ],
            },
        )

    with _make_gateway(tmp_path, mixed_handler) as gw:
        out = BoundedAgentLoop(gw, _loop_cfg(max_steps=3)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert out.terminated_reason == "PROTOCOL_ERROR"

    # Last step readonly call must also be rejected as PROTOCOL_ERROR
    def last_readonly(_req: httpx.Request) -> httpx.Response:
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
                                    "id": "r1",
                                    "type": "function",
                                    "function": {
                                        "name": "inspect_item",
                                        "arguments": '{"key":"x"}',
                                    },
                                }
                            ],
                        }
                    }
                ],
            },
        )

    with _make_gateway(tmp_path, last_readonly) as gw:
        out2 = BoundedAgentLoop(gw, _loop_cfg(max_steps=1)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert out2.terminated_reason == "PROTOCOL_ERROR"


def test_bounded_loop_propagates_terminating_redaction_error(tmp_path: Path) -> None:
    def ok_resp(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    with _make_gateway(tmp_path, ok_resp) as gw:

        def boom(_s: str) -> str:
            raise RedactionError("boom")

        gw._redact.text = boom  # type: ignore[method-assign]
        with pytest.raises(RedactionError):
            BoundedAgentLoop(gw, _loop_cfg(max_steps=2)).run(
                initial_messages=[{"role": "user", "content": "start"}],
                readonly_handler=_ok_handler,
            )


def test_bounded_loop_final_step_hint_appends_merges_and_skips_repair_or_single_step(
    tmp_path: Path,
) -> None:
    # Case 1: max_steps=1 -> NO redundant user hint appended
    seen_single: list[list[dict[str, Any]]] = []

    def single_handler(req: httpx.Request) -> httpx.Response:
        seen_single.append(json.loads(req.content.decode("utf-8"))["messages"])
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
                                        "name": "submit_result",
                                        "arguments": '{"answer":"ok","score":1}',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "c1", single_handler) as gw:
        out = BoundedAgentLoop(gw, _loop_cfg(max_steps=1)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert out.terminated_reason == "SUBMITTED"
    assert len(seen_single[0]) == 1
    assert seen_single[0][0]["content"] == "start"

    # Case 2: readonly turn -> final step appends persona-neutral user hint after tool obs
    seen_ro: list[list[dict[str, Any]]] = []

    def ro_then_submit(req: httpx.Request) -> httpx.Response:
        msgs = json.loads(req.content.decode("utf-8"))["messages"]
        seen_ro.append(msgs)
        if len(seen_ro) == 1:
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
                                        "id": "r1",
                                        "type": "function",
                                        "function": {
                                            "name": "inspect_item",
                                            "arguments": '{"key":"a"}',
                                        },
                                    }
                                ],
                            }
                        }
                    ]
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
                                    "id": "s2",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": '{"answer":"final","score":1}',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "c2", ro_then_submit) as gw:
        out2 = BoundedAgentLoop(gw, _loop_cfg(max_steps=2)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert out2.terminated_reason == "SUBMITTED"
    assert [m["role"] for m in seen_ro[1]] == ["user", "assistant", "tool", "user"]
    assert "Do not output placeholder text." in seen_ro[1][-1]["content"]
    assert "remediation" not in seen_ro[1][-1]["content"].lower()

    # Case 3: non-tool text turn -> final step MERGES into last user message (no user->user!)
    seen_merge: list[list[dict[str, Any]]] = []

    def text_then_submit(req: httpx.Request) -> httpx.Response:
        msgs = json.loads(req.content.decode("utf-8"))["messages"]
        seen_merge.append(msgs)
        if len(seen_merge) == 1:
            return httpx.Response(
                200, json={"choices": [{"message": {"role": "assistant", "content": "thinking"}}]}
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": '{"answer":"merged","score":1}',
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "c3", text_then_submit) as gw:
        out3 = BoundedAgentLoop(gw, _loop_cfg(max_steps=2)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert out3.terminated_reason == "SUBMITTED"
    roles3 = [m["role"] for m in seen_merge[1]]
    assert roles3 == ["user", "assistant", "user"]
    assert "Do not output placeholder text." in seen_merge[1][-1]["content"]

    # Case 4: tool-based verifier repair on step 1 -> step 2 (final) does NOT append extra hint
    seen_repair: list[list[dict[str, Any]]] = []

    def submit_twice(req: httpx.Request) -> httpx.Response:
        msgs = json.loads(req.content.decode("utf-8"))["messages"]
        seen_repair.append(msgs)
        ans = "bad" if len(seen_repair) == 1 else "good"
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
                                    "id": f"sub_{len(seen_repair)}",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": json.dumps({"answer": ans, "score": 1}),
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "c4", submit_twice) as gw:
        out4 = BoundedAgentLoop(gw, _loop_cfg(max_steps=2)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
            verifier_hook=lambda p: VerifierResult(
                passed=(p.answer == "good"),
                failures=() if p.answer == "good" else ("need good",),
            ),
        )
    assert out4.terminated_reason == "SUBMITTED"
    assert [m["role"] for m in seen_repair[1]] == ["user", "assistant", "tool"]


def test_attempts_timing_and_turn_replacement(tmp_path, monkeypatch):
    import time

    from yasasa.gateway import BudgetExceededError

    now = 0
    monkeypatch.setattr(time, "monotonic_ns", lambda: now)

    def response(req):
        msgs = json.loads(req.content)["messages"]
        if len(msgs) > 1:
            tools = [m["content"] for m in msgs if m["role"] == "tool"]
            assert len(tools) == 10 and sum(map(len, tools)) <= 16000
            assert json.loads(tools[4])["ok"]
            return httpx.Response(200, json={"choices": [{"message": {"content": "unknown"}}]})
        calls = [
            dict(
                id=str(i),
                function=dict(name="inspect_item", arguments=json.dumps(dict(key=max(0, i - 1)))),
            )
            for i in range(10)
        ]
        return httpx.Response(200, json={"choices": [{"message": {"tool_calls": calls}}]})

    def read(step, cid, name, args):
        nonlocal now
        now += 18_000_000
        return AgentToolObservation(
            json.dumps({"ok": True, "content": "a" * 3950}),
            AgentTraceStep(step, name, True, "TRUNCATED", truncated=True, reasons=("CHAR_LIMIT",)),
        )

    with _make_gateway(tmp_path, response) as gw:
        loop = BoundedAgentLoop(gw, _loop_cfg(2))
        result = loop.run(
            initial_messages=[dict(role="user", content="test")], readonly_handler=read
        )
        assert result.attempted_turns == 2 and result.terminated_reason == "MAX_STEPS_EXCEEDED"
        assert result.trust_domain == loop.active_trust_domain is not None
        assert result.trace[1].duplicate_suppressed and result.trace[1].elapsed_ms == 0
        assert result.trace[-1].status_code == "BATCH_LIMIT_SKIPPED"
        step = result.trace[4]
        assert step.elapsed_ms == 18 and step.ok and step.reasons == ("CHAR_LIMIT", "TURN_LIMIT")
        assert step.status_code == "TURN_OUTPUT_BUDGET_EXCEEDED" and step.delivered_chars < 200

        def abort(*args):
            nonlocal now
            now += 18_000_000
            raise BudgetExceededError("budget")

        out = loop.run(initial_messages=[dict(role="user", content="test")], readonly_handler=abort)
        assert out.readonly_ms == 18 and out.attempted_turns == 1 and out.trace == []
        assert out.terminated_reason == "BUDGET_EXCEEDED"


def test_bounded_loop_repairs_malformed_tool_args_json_once(tmp_path: Path) -> None:
    # 1. Recoverable: malformed JSON on step 1 -> single repair turn -> valid submit on step 2
    seen_recover: list[list[dict[str, Any]]] = []

    def recover_handler(req: httpx.Request) -> httpx.Response:
        msgs = json.loads(req.content.decode("utf-8"))["messages"]
        seen_recover.append(msgs)
        if len(seen_recover) == 1:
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
                                        "id": "bad_1",
                                        "type": "function",
                                        "function": {
                                            "name": "submit_result",
                                            "arguments": '{"answer":"trunc',
                                        },
                                    }
                                ],
                            }
                        }
                    ]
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
                                    "id": "good_2",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": '{"answer":"fixed","score":7}',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "rec", recover_handler) as gw:
        out = BoundedAgentLoop(gw, _loop_cfg(max_steps=2)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert out.terminated_reason == "SUBMITTED"
    assert out.payload == _SampleSubmission(answer="fixed", score=7)
    assert out.attempted_turns == 2
    assert out.trace[0].status_code == "INVALID_TOOL_ARGS_JSON"
    assert out.trace[0].ok is False
    # Strict user/assistant alternation, malformed tool_calls omitted, final hint merged
    assert [m["role"] for m in seen_recover[1]] == ["user", "assistant", "user"]
    assert "tool_calls" not in seen_recover[1][1]
    assert seen_recover[1][1]["content"] == "[Malformed tool call arguments omitted]"
    assert "invalid JSON arguments" in seen_recover[1][2]["content"]
    assert "Do not output placeholder text." in seen_recover[1][2]["content"]

    # 2. Bounded: two consecutive malformed JSON turns -> PROTOCOL_ERROR (no 3rd call)
    bad_calls = 0

    def always_bad(_req: httpx.Request) -> httpx.Response:
        nonlocal bad_calls
        bad_calls += 1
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
                                    "id": f"bad_{bad_calls}",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": '["not-an-object"]',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "exhaust", always_bad) as gw:
        out2 = BoundedAgentLoop(gw, _loop_cfg(max_steps=4)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert bad_calls == 2
    assert out2.terminated_reason == "PROTOCOL_ERROR"
    assert out2.failure_class == "PROTOCOL"
    assert out2.attempted_turns == 2

    # 3. Last step malformed JSON -> immediate PROTOCOL_ERROR without retry
    last_calls = 0

    def last_bad(_req: httpx.Request) -> httpx.Response:
        nonlocal last_calls
        last_calls += 1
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
                                    "id": "bad_last",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": "{unclosed",
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "last", last_bad) as gw:
        out3 = BoundedAgentLoop(gw, _loop_cfg(max_steps=1)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert last_calls == 1
    assert out3.terminated_reason == "PROTOCOL_ERROR"

    # 4. Structural violation (mixed readonly + terminal with bad JSON) -> NO retry
    mixed_calls = 0

    def mixed_bad(_req: httpx.Request) -> httpx.Response:
        nonlocal mixed_calls
        mixed_calls += 1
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
                                    "id": "m1",
                                    "type": "function",
                                    "function": {
                                        "name": "inspect_item",
                                        "arguments": "{bad",
                                    },
                                },
                                {
                                    "id": "m2",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": '{"answer":"ok","score":1}',
                                    },
                                },
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path / "mixed_bad", mixed_bad) as gw:
        out4 = BoundedAgentLoop(gw, _loop_cfg(max_steps=4)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )
    assert mixed_calls == 1
    assert out4.terminated_reason == "PROTOCOL_ERROR"


def test_bounded_loop_final_step_invalid_schema_preserves_safe_error_detail(tmp_path: Path) -> None:
    secret_val = "sk-final-step-secret-do-not-leak-987654"

    def invalid_final(_req: httpx.Request) -> httpx.Response:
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
                                    "id": "bad_schema_final",
                                    "type": "function",
                                    "function": {
                                        "name": "submit_result",
                                        "arguments": json.dumps(
                                            {
                                                "answer": "ok",
                                                "score": "not-an-int",
                                                "extra_field": secret_val,
                                            }
                                        ),
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with _make_gateway(tmp_path, invalid_final) as gw:
        out = BoundedAgentLoop(gw, _loop_cfg(max_steps=1)).run(
            initial_messages=[{"role": "user", "content": "start"}],
            readonly_handler=_ok_handler,
        )

    assert out.terminated_reason == "MAX_STEPS_EXCEEDED"
    assert out.failure_class == "MAX_STEPS"
    assert out.attempted_turns == 1
    assert out.trace[-1].status_code == "INVALID_SCHEMA"
    assert out.error_reason is not None
    assert "INVALID_SCHEMA" in out.error_reason
    assert "score:int_parsing" in out.error_reason
    assert "extra_field:extra_forbidden" in out.error_reason
    assert secret_val not in out.error_reason
    assert "not-an-int" not in out.error_reason
