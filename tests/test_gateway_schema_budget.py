import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import httpx
import pytest
from pydantic import BaseModel

from yasasa.config import Endpoint, Settings
from yasasa.gateway import (
    BudgetExceededError,
    ModelGatewayError,
    SchemaValidationFailedError,
    TieredModelGateway,
    strip_markdown_fences,
)


class Reply(BaseModel):
    count: int


PRIMARY = Endpoint(base_url="http://127.0.0.1:3425/v1", model="first", api_key="mock-secret")
BACKUP = Endpoint(base_url="http://127.0.0.1:3426/v1", model="second")


def response(content: str = '{"count":1}', total: int | None = 5) -> httpx.Response:
    body = {"choices": [{"message": {"content": content}}]}
    if total is not None:
        body["usage"] = {"prompt_tokens": 2, "completion_tokens": total - 2, "total_tokens": total}
    return httpx.Response(200, json=body)


@pytest.mark.parametrize("marker", ["```", "```json", "```JSON", "````json"])
def test_fences_are_free(marker: str) -> None:
    content = "  " + marker + '\n{"count":1}\n' + "`" * marker.count("`") + "\n"
    assert strip_markdown_fences(content) == '{"count":1}'
    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY], max_llm_calls=1),
        transport=httpx.MockTransport(lambda _: response(content)),
    )
    assert gateway.call_structured("fast", "hello", Reply).data.count == 1
    assert gateway.budget.llm_calls_used == 1


def test_repairs_invalid_json_then_strict_type_on_same_endpoint() -> None:
    messages = []
    answers = iter(["invalid mock-secret", '{"count":"1"}', '{"count":1}'])

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["model"] == "first"
        messages.append(body["messages"])
        return response(next(answers))

    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY, BACKUP]), transport=httpx.MockTransport(handle)
    )
    result = gateway.call_structured("fast", "hello", Reply)
    assert result.data.count == 1
    assert "json_invalid" in messages[1][-1]["content"]
    assert "int_type" in messages[2][-1]["content"]
    assert "count" in messages[2][-1]["content"]
    assert "mock-secret" not in repr(messages)
    assert gateway.budget.llm_calls_used == 3
    assert gateway.budget.settled_tokens == 15


def test_schema_failure_after_two_repairs() -> None:
    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY, BACKUP]),
        transport=httpx.MockTransport(lambda _: response('{"mistake":"mock-secret"}')),
    )
    with pytest.raises(SchemaValidationFailedError) as caught:
        gateway.call_structured("fast", "hello", Reply)
    assert isinstance(caught.value, ModelGatewayError)
    assert caught.value.code == "SCHEMA_VALIDATION_FAILED"
    assert "count" in str(caught.value)
    assert "mock-secret" not in str(caught.value)
    assert gateway.budget.llm_calls_used == 3
    assert gateway.budget.usage_status == "actual"


@pytest.mark.parametrize("limit", range(5))
def test_every_attempt_must_pass_call_gate(limit: int) -> None:
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content)["model"])
        if len(calls) <= 2:
            return httpx.Response(429)
        return response("{}" if len(calls) == 3 else '{"count":1}')

    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY, BACKUP], max_llm_calls=limit),
        transport=httpx.MockTransport(handle),
        sleep=lambda _: None,
        max_retries=1,
    )
    with pytest.raises(BudgetExceededError):
        gateway.call_structured("fast", "hello", Reply)
        gateway.call_structured("fast", "hello", Reply, repair_feedback="review again")
    assert calls == ["first", "first", "second", "second"][:limit]
    assert gateway.budget.llm_calls_used == limit
    assert gateway.budget.budget_tripped
    assert gateway.budget.in_flight_reserved == 0


def test_usage_status_and_settlement() -> None:
    answers = iter([response(), response(total=None)])
    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY], strong=[BACKUP]),
        transport=httpx.MockTransport(lambda _: next(answers)),
    )
    assert gateway.telemetry_fields()["usage_status"] == "none"
    actual = gateway.call_structured("fast", "hello", Reply)
    assert not actual.usage_estimated
    assert (actual.prompt_tokens, actual.completion_tokens, actual.total_tokens) == (2, 3, 5)
    assert gateway.telemetry_fields()["usage_status"] == "actual"
    estimated = gateway.call_structured("strong", "hello", Reply)
    assert estimated.usage_estimated and estimated.total_tokens > 0
    assert gateway.telemetry_fields()["usage_status"] == "mixed"
    assert gateway.budget.tokens_by_tier == {"fast": 5, "strong": estimated.total_tokens}
    assert gateway.budget.settled_tokens == 5 + estimated.total_tokens


def test_timeout_estimated_without_refunding_call() -> None:
    def handle(_: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("mock-secret")

    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY]), transport=httpx.MockTransport(handle), max_retries=0
    )
    with pytest.raises(ModelGatewayError, match="TIMEOUT"):
        gateway.call_structured("fast", "x", Reply)
    assert gateway.budget.llm_calls_used == 1
    assert gateway.budget.usage_status == "estimated"
    assert gateway.budget.settled_tokens > 0
    assert gateway.budget.in_flight_reserved == 0


@pytest.mark.parametrize("total", [10, 15])
def test_settled_tokens_and_actual_overrun_trip_breaker(total: int) -> None:
    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY], max_total_tokens=10, max_output_tokens=9),
        transport=httpx.MockTransport(lambda _: response(total=total)),
    )
    gateway.call_structured("fast", "x", Reply)
    assert gateway.budget.settled_tokens == total
    assert gateway.budget.budget_tripped == (total > 10)
    with pytest.raises(BudgetExceededError):
        gateway.call_structured("fast", "x", Reply)
    assert gateway.budget.llm_calls_used == 1
    assert gateway.budget.budget_tripped


def test_prompt_plus_max_output_rejected_before_send() -> None:
    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY], max_output_tokens=8, max_total_tokens=10),
        transport=httpx.MockTransport(lambda _: pytest.fail("sent over budget")),
    )
    with pytest.raises(BudgetExceededError):
        gateway.call_structured("fast", "123456789012", Reply)
    assert gateway.budget.llm_calls_used == gateway.budget.in_flight_reserved == 0
    assert gateway.budget.usage_status == "none"
    assert gateway.telemetry_fields()["budget_tripped"]


def test_in_flight_reservations_across_threads() -> None:
    started, release = Event(), Event()

    def handle(_: httpx.Request) -> httpx.Response:
        started.set()
        assert release.wait(5)
        return response()

    gateway = TieredModelGateway(
        Settings(fast=[PRIMARY], strong=[BACKUP], max_output_tokens=8, max_total_tokens=17),
        transport=httpx.MockTransport(handle),
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(gateway.call_structured, "fast", "x", Reply)
        try:
            assert started.wait(5)
            assert gateway.budget.in_flight_reserved == 9
            with pytest.raises(BudgetExceededError):
                gateway.call_structured("strong", "x", Reply)
        finally:
            release.set()
        assert first.result().data.count == 1
    assert gateway.budget.in_flight_reserved == 0
    assert gateway.budget.llm_calls_used == 1
    assert gateway.budget.tokens_by_tier == {"fast": 5}


def test_cached_tokens_require_raw_provider_counts():
    from yasasa.gateway.budget import Usage

    for prompt in [None, True, 100, 121]:
        for cached in [None, -1, True, 101, 0, 40]:
            sample = Usage.from_response(
                dict(
                    prompt_tokens=prompt,
                    total_tokens=120,
                    completion_tokens=20,
                    prompt_tokens_details=dict(cached_tokens=cached),
                ),
                100,
                "",
            )
            expected = (
                cached if prompt == 100 and type(cached) is int and 0 <= cached <= 100 else None
            )
            assert sample.cached_tokens == expected
    assert Usage.from_response(None, 100, "").cached_tokens is None
