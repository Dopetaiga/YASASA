"""Tests for OpenAI tool calling, isolation guards, reasoning_effort & redaction (Tasks 3.1-3.2)."""

from __future__ import annotations

import json

import httpx
import pytest
from pydantic import BaseModel

from yasa_agent.config import Endpoint, Settings
from yasa_agent.gateway import ModelGatewayError, Redactor, TieredModelGateway
from yasa_agent.tools import get_openai_tool_schemas


class _Mini(BaseModel):
    ok: bool


def test_call_with_tools_handles_null_content_and_passes_reasoning_effort() -> None:
    seen_bodies: list[dict[str, object]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        seen_bodies.append(body)
        if len(seen_bodies) == 1:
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
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "read_symbol_definition",
                                            "arguments": '{"symbol":"shell_exec_tool"}',
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 40, "completion_tokens": 15, "total_tokens": 55},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {"name": "submit_verdict", "arguments": "{}"},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 80, "completion_tokens": 20, "total_tokens": 100},
            },
        )

    ep = Endpoint(
        base_url="http://127.0.0.1:3425/v1",
        model="gpt-6.2-sol",
        reasoning_effort="low",
    )
    gw = TieredModelGateway(
        Settings(strong=[ep], max_llm_calls=5, max_total_tokens=10_000),
        transport=httpx.MockTransport(handler),
    )
    tools = get_openai_tool_schemas(include_readonly=True)
    messages: list[dict[str, object]] = [{"role": "user", "content": "Investigate slice"}]

    t1 = gw.call_with_tools("strong", messages, tools)
    assert t1.content == ""
    assert len(t1.tool_calls) == 1
    assert t1.tool_calls[0]["id"] == "call_1"
    assert seen_bodies[0]["reasoning_effort"] == "low"
    assert seen_bodies[0]["tools"] == tools

    messages.append({"role": "assistant", "content": None, "tool_calls": t1.tool_calls})
    messages.append(
        {"role": "tool", "tool_call_id": "call_1", "content": '{"ok":true,"content":"os.system"}'}
    )
    t2 = gw.call_with_tools(
        "strong",
        messages,
        tools,
        tool_choice={"type": "function", "function": {"name": "submit_verdict"}},
        pinned_endpoint_index=t1.endpoint_index,
    )
    assert t2.tool_calls[0]["function"]["name"] == "submit_verdict"
    assert not t2.mixed_model
    assert gw.budget.llm_calls_used == 2
    assert gw.budget.settled_tokens == 155


def test_non_loopback_source_blocked_by_default_while_connectivity_allowed() -> None:
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"ok":true}'}, "finish_reason": "stop"}]},
        )

    cloud = Endpoint(base_url="https://api.example.org/v1", model="remote")
    gw = TieredModelGateway(
        Settings(fast=[cloud], strong=[cloud], allow_external_source_transfer=False),
        transport=httpx.MockTransport(handler),
    )
    # Connectivity probe has contains_source=False -> allowed
    probes = gw.check_connectivity("fast")
    assert probes == [("https://api.example.org/v1 (remote)", True, "OK")]
    assert calls == 1

    # Source-bearing structured & tool calls -> blocked before HTTP!
    with pytest.raises(ModelGatewayError, match="EXTERNAL_SOURCE_TRANSFER_FORBIDDEN"):
        gw.call_structured("fast", "source code", _Mini)
    with pytest.raises(ModelGatewayError, match="EXTERNAL_SOURCE_TRANSFER_FORBIDDEN"):
        gw.call_with_tools("strong", [{"role": "user", "content": "code"}], [])
    assert calls == 1


def test_offline_hard_lock_and_cross_trust_domain_fallback_prohibition() -> None:
    sent = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal sent
        sent += 1
        if req.url.port == 3425:
            return httpx.Response(503)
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
                                    "function": {"name": "submit_verdict", "arguments": "{}"},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            },
        )

    ep_a = Endpoint(base_url="http://127.0.0.1:3425/v1", model="m-a")
    ep_b_diff_port = Endpoint(base_url="http://127.0.0.1:3426/v1", model="m-b")

    # 1. offline=True hard-blocks even loopback endpoints with budget
    gw_off = TieredModelGateway(
        Settings(strong=[ep_a], max_llm_calls=10, max_total_tokens=10_000),
        transport=httpx.MockTransport(handler),
        offline=True,
    )
    with pytest.raises(ModelGatewayError, match="OFFLINE_MODE_FORBIDDEN"):
        gw_off.call_with_tools("strong", [{"role": "user", "content": "x"}], [])
    assert sent == 0

    # 2. Pinned multi-turn session refuses cross-trust-domain fallback (port 3425 -> 3426)!
    gw_pin = TieredModelGateway(
        Settings(strong=[ep_a, ep_b_diff_port], max_llm_calls=10, max_total_tokens=10_000),
        transport=httpx.MockTransport(handler),
        max_retries=0,
    )
    with pytest.raises(ModelGatewayError, match="HTTP 503"):
        gw_pin.call_with_tools(
            "strong",
            [{"role": "user", "content": "turn2"}],
            [],
            pinned_endpoint_index=0,
        )
    assert sent == 1  # Never forwarded turn2 to port 3426!


def test_unified_redactor_scrubs_pem_blocks_tokens_and_password_literals() -> None:
    red = Redactor(())
    sample = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAsecretdata\n"
        "-----END RSA PRIVATE KEY-----\n"
        "password = 'SuperSecretPassword123'\n"
        "token = 'sk-proj-1234567890abcdef'\n"
        "gh = 'ghp_1234567890abcdef123456'\n"
    )
    cleaned = red.text(sample)
    for leaked in ("MIIEowIBAAKCAQEAsecretdata", "SuperSecretPassword123", "sk-proj-", "ghp_1234"):
        assert leaked not in cleaned
    assert "[REDACTED]" in cleaned
