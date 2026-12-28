import json
import logging
from pathlib import Path

import httpx
import pytest
from pydantic import BaseModel

from yasa_agent.config import Endpoint, Settings
from yasa_agent.gateway import ModelGatewayError, TieredModelGateway


class Reply(BaseModel):
    ok: bool


LOCAL = Endpoint(base_url="http://127.0.0.1:3425/v1/", model="magpie")
CLOUD = Endpoint(base_url="https://example.org/v1", api_key="cloud-secret", model="large")


def success() -> httpx.Response:
    return httpx.Response(
        200, json={"choices": [{"message": {"content": '{"ok":true}'}, "finish_reason": "stop"}]}
    )


def test_standard_protocol_and_keyless_local() -> None:
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return success()

    settings = Settings(
        fast=[LOCAL],
        strong=[CLOUD],
        max_output_tokens=123,
        allow_external_source_transfer=True,
    )
    with TieredModelGateway(settings, transport=httpx.MockTransport(handle)) as gateway:
        assert gateway.call_structured("fast", "你好", Reply).data.ok
        assert gateway.call_structured("strong", "你好", Reply).model_used == "large"
    local, cloud = requests
    assert "Authorization" not in local.headers
    assert cloud.headers["Authorization"] == "Bearer cloud-secret"
    for request, endpoint in zip(requests, [LOCAL, CLOUD], strict=True):
        assert request.method == "POST"
        assert str(request.url) == str(endpoint.base_url).rstrip("/") + "/chat/completions"
        assert request.headers["Content-Type"] == "application/json"
        assert json.loads(request.content) == {
            "model": endpoint.model,
            "messages": [{"role": "user", "content": "你好"}],
            "max_tokens": 123,
        }


@pytest.mark.parametrize("failure", [429, 500, 503, httpx.ReadTimeout, httpx.ConnectError])
def test_backoff_then_fallback(failure: int | type[httpx.HTTPError]) -> None:
    calls = []
    delays = []

    def handle(request: httpx.Request) -> httpx.Response:
        model = json.loads(request.content)["model"]
        calls.append(model)
        if model == "large":
            return success()
        if isinstance(failure, int):
            return httpx.Response(failure, text="busy")
        raise failure("unavailable")

    gateway = TieredModelGateway(
        Settings(fast=[LOCAL, CLOUD], allow_external_source_transfer=True),
        transport=httpx.MockTransport(handle),
        sleep=delays.append,
    )
    result = gateway.call_structured("fast", "hello", Reply)
    assert calls == ["magpie"] * 3 + ["large"]
    assert delays == [0.5, 1.0]
    assert result.model_used == "large"
    assert gateway.budget.llm_calls_used == 4
    assert gateway.budget.in_flight_reserved == 0


@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (httpx.Response(200, content=b""), "EMPTY_RESPONSE"),
        (httpx.Response(200, text="<html>"), "NON_JSON_RESPONSE"),
        (httpx.Response(200, json={"choices": []}), "EMPTY_RESPONSE"),
        (httpx.Response(200, json={"choices": [{"message": {"content": " "}}]}), "EMPTY_RESPONSE"),
        (httpx.Response(200, json={"choices": [None]}), "EMPTY_RESPONSE"),
        (httpx.Response(200, json=[]), "INVALID_RESPONSE"),
    ],
)
def test_malformed_envelope(response: httpx.Response, reason: str) -> None:
    gateway = TieredModelGateway(
        Settings(fast=[LOCAL]), transport=httpx.MockTransport(lambda _: response)
    )
    with pytest.raises(ModelGatewayError, match=reason):
        gateway.call_structured("fast", "hello", Reply)
    assert gateway.budget.llm_calls_used == 1
    assert gateway.budget.settled_tokens > 0
    assert gateway.budget.usage_status == "estimated"


@pytest.mark.parametrize("content", ['{"ok":true}', '{"ok":', ""])
def test_truncation_never_accepted_or_repaired(content: str) -> None:
    body = {
        "choices": [{"message": {"content": content}, "finish_reason": "length"}],
        "usage": {"total_tokens": 17},
    }
    gateway = TieredModelGateway(
        Settings(fast=[LOCAL]),
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json=body)),
    )
    with pytest.raises(ModelGatewayError, match="TRUNCATED_RESPONSE"):
        gateway.call_structured("fast", "hello", Reply)
    assert gateway.budget.llm_calls_used == 1
    assert gateway.budget.tokens_by_tier == {"fast": 17}


def test_all_failed_and_connectivity_are_safe(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    private = Endpoint(
        base_url="https://user:passcode@example.org/v1?private=url-secret#frag",
        model="third",
        headers={"Authorization": "Bearer header-secret"},
        params={"param-name": "param-secret"},
    )

    def handle(request: httpx.Request) -> httpx.Response:
        match json.loads(request.content)["model"]:
            case "magpie":
                return httpx.Response(429)
            case "large":
                return httpx.Response(502, text="Authorization: Bearer cloud-secret")
            case _:
                assert request.headers["Authorization"] == "Bearer header-secret"
                assert request.url.params["private"] == "url-secret"
                assert request.url.params["param-name"] == "param-secret"
                raise httpx.ConnectTimeout(f"{request.url} header-secret")

    settings = Settings(
        fast=[LOCAL, CLOUD, private],
        cache_path=tmp_path / "test.db",
        allow_external_source_transfer=True,
    )
    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(handle), max_retries=0)
    with pytest.raises(ModelGatewayError) as caught:
        gateway.call_structured("fast", "hello", Reply)
    failures = caught.value.failures
    assert [error for _, error in failures] == ["HTTP 429", "HTTP 502", "TIMEOUT"]
    probes = gateway.check_connectivity("fast")
    assert probes == [(label, False, reason) for label, reason in failures]
    assert probes[-1][0] == "https://example.org/v1 (third)"
    assert not settings.cache_path.exists()
    combined = f"{caught.value!r} {probes} {caplog.text}"
    for secret in ("secret", "Authorization", "passcode", "param-name", "Bearer", "frag"):
        assert secret not in combined


def test_connectivity_checks_every_endpoint_even_after_success() -> None:
    gateway = TieredModelGateway(
        Settings(strong=[LOCAL, CLOUD]), transport=httpx.MockTransport(lambda _: success())
    )
    assert [ok for _, ok, _ in gateway.check_connectivity("strong")] == [True, True]
    assert gateway.budget.llm_calls_used == 2
    with pytest.raises(ModelGatewayError, match="No endpoints"):
        gateway.call_structured("fast", "hello", Reply)
