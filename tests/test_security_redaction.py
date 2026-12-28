"""Unit tests for unified Fail-Closed security redaction boundary (redaction_v3)."""

from __future__ import annotations

import httpx
import pytest
from pydantic import BaseModel

from yasa_agent.config import Endpoint, Settings
from yasa_agent.gateway import TieredModelGateway
from yasa_agent.gateway.redaction import (
    REDACTION_POLICY_VERSION as GATEWAY_REDACTION_VERSION,
)
from yasa_agent.gateway.redaction import RedactionError as GatewayRedactionError
from yasa_agent.security import (
    REDACTED_TOKEN,
    REDACTION_POLICY_VERSION,
    RedactionError,
    Redactor,
    contains_credential_pattern,
    contains_unredacted_credential,
    extract_endpoint_secrets,
    redact_log_text,
)


class _DummyResp(BaseModel):
    ok: bool


def test_redaction_v3_reexports_and_strongest_regex_union() -> None:
    assert REDACTION_POLICY_VERSION == "redaction_v3"
    assert GATEWAY_REDACTION_VERSION == "redaction_v3"
    assert GatewayRedactionError is RedactionError

    redactor = Redactor(())
    samples = [
        ("sk-first", "sk-first"),
        ("Authorization: Token 'quoted credential'", "quoted credential"),
        ("api_key='spaced secret value'", "spaced secret value"),
        ("password = 'MyDbPassword123'", "MyDbPassword123"),
        ("-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----", "SECRET"),
    ]
    for raw, secret in samples:
        cleaned = redactor.text(raw)
        assert secret not in cleaned
        assert REDACTED_TOKEN in cleaned
        assert contains_credential_pattern(raw)
        assert contains_unredacted_credential(raw)
        assert not contains_unredacted_credential(cleaned)


@pytest.mark.parametrize(
    "safe",
    [
        "password = '[REDACTED]'",
        'password = "[REDACTED]"',
        "api_key: [REDACTED]",
        "Authorization: [REDACTED]",
        'Authorization: "Bearer [REDACTED]"',
        'Authorization: Token "[REDACTED]"',
        "Ensure authorization checks are enforced",
        "validate token expiry",
    ],
)
def test_recheck_ignores_placeholders_and_prose(safe: str) -> None:
    assert not contains_unredacted_credential(safe, ("",))
    assert contains_unredacted_credential(safe + "\npassword='real'")


@pytest.mark.parametrize(
    "raw",
    ["sk-abcde", "Authorization: Bearer real_tok", 'password = "secret123"', "Bearer real_tok"],
)
def test_recheck_rejects_remaining_credentials(raw: str) -> None:
    assert contains_unredacted_credential(raw)
    assert not contains_unredacted_credential(Redactor(()).text(raw))


def test_recheck_matches_extra_secrets_and_partial_masks() -> None:
    assert contains_unredacted_credential("opaque value", ("", "opaque"))
    assert contains_unredacted_credential("password='[REDACTED]suffix'")
    assert contains_unredacted_credential("api_key: [REDACTED]\napi_key: plaintext")


def test_configured_short_and_long_secrets_redacted_globally() -> None:
    ep = Endpoint(
        base_url="http://user:pw5@127.0.0.1:3425/v1?sig=tok7",
        model="m",
        api_key="short",
        headers={"X-Custom": "Bearer inner123"},
        params={"q": "qval9"},
    )
    secrets, fields = extract_endpoint_secrets([ep])
    for expected in ("short", "pw5", "tok7", "inner123", "qval9"):
        assert expected in secrets
    assert "x-custom" in fields

    redactor = Redactor([ep], extra_secrets=["k3"])
    blob = "path=/tmp/short/x pw5 tok7 inner123 qval9 k3"
    cleaned = redactor.text(blob)
    for expected in ("short", "pw5", "tok7", "inner123", "qval9", "k3"):
        assert expected not in cleaned

    assert "sk-first" not in redact_log_text("err sk-first Bearer abcdef")


def test_redaction_error_is_terminating_no_fallback_or_retry(tmp_path) -> None:
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"ok": true}'}}]},
        )

    settings = Settings(
        fast=[
            Endpoint(base_url="http://127.0.0.1:3425/v1", model="primary"),
            Endpoint(base_url="http://127.0.0.1:3426/v1", model="fallback"),
        ],
        cache_path=tmp_path / "cache.db",
    )
    with TieredModelGateway(
        settings,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    ) as gw:

        def boom(_text: str) -> str:
            raise RedactionError("simulated redaction failure")

        gw._redact.text = boom  # type: ignore[method-assign]

        with pytest.raises(RedactionError):
            gw.call_structured("fast", "hello", _DummyResp)
        assert calls == 0

        with pytest.raises(RedactionError):
            gw.call_with_tools(
                "fast",
                [{"role": "user", "content": "hello"}],
                [],
            )
        assert calls == 0
