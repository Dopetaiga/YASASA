"""Unit tests for unified Fail-Closed security redaction boundary (redaction_v4)."""

from __future__ import annotations

import httpx
import pytest
from pydantic import BaseModel

from yasasa.config import Endpoint, Settings
from yasasa.gateway import TieredModelGateway
from yasasa.gateway.redaction import (
    REDACTION_POLICY_VERSION as GATEWAY_REDACTION_VERSION,
)
from yasasa.gateway.redaction import RedactionError as GatewayRedactionError
from yasasa.security import (
    EXEMPT_KEY_NAMES,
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


def test_redaction_v4_reexports_and_strongest_regex_union() -> None:
    assert REDACTION_POLICY_VERSION == "redaction_v4"
    assert GATEWAY_REDACTION_VERSION == "redaction_v4"
    assert GatewayRedactionError is RedactionError
    assert "key_id" not in EXEMPT_KEY_NAMES

    redactor = Redactor(())
    samples = [
        ("sk-first", "sk-first"),
        ("Authorization: Token 'quoted credential'", "quoted credential"),
        ("api_key='spaced secret value'", "spaced secret value"),
        ("password = 'MyDbPassword123'", "MyDbPassword123"),
        ("-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----", "SECRET"),
        ("secret: abc123", "abc123"),
        ("db_password = xyz", "xyz"),
        ("client_secret: superval", "superval"),
        ("auth_passwd = p@ss99", "p@ss99"),
        ("session_token: tokval88", "tokval88"),
        ("signing_key = signval77", "signval77"),
        ("key_id: k999", "k999"),
        ("access_key_id: myid123", "myid123"),
        ("aws_access_key_id = mykey123", "mykey123"),
    ]
    for raw, secret in samples:
        cleaned = redactor.text(raw)
        assert secret not in cleaned, f"{secret!r} leaked in {cleaned!r}"
        assert REDACTED_TOKEN in cleaned
        assert contains_credential_pattern(raw), f"pattern missed {raw!r}"
        assert contains_unredacted_credential(raw), f"recheck missed {raw!r}"
        assert not contains_unredacted_credential(cleaned), f"false positive on {cleaned!r}"


@pytest.mark.parametrize(
    "safe",
    [
        "password = '[REDACTED]'",
        'password = "[REDACTED]"',
        "secret: [REDACTED]",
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
    "untouched",
    [
        "password = '[REDACTED]'",
        'password = "[REDACTED]"',
        "secret: [REDACTED]",
        "validate token expiry",
        "password = os.environ['DB_PW']",
        'password = os.environ.get("DB_PW")',
        "token: process.env.API_TOKEN",
        "secret: getenv('S')",
        'secret = os.getenv("S")',
        "db_password: ${DB_PW}",
        'db_password: "${DB_PW}"',
        "token: true",
        "db_secret: false",
        "password: null",
        "db_pass: None",
        "api_secret: 42",
        "mirror_key: str",
        "if user_token == expected_token:",
        "if secret:\n    load()",
        "token = _active.set(collector)",
    ],
)
def test_redactor_and_recheck_leave_expressions_untouched(untouched: str) -> None:
    assert Redactor(()).text(untouched) == untouched
    assert not contains_unredacted_credential(untouched, ("",))
    assert contains_unredacted_credential(untouched + "\npassword='real'")


@pytest.mark.parametrize(
    "exempt_line",
    [
        "primary_key: user_id",
        "foreign_key: org_id",
        "cache_key: k1",
        "sort_key: ts",
        "public_key: pk1",
        "max_tokens: 4096",
        "token_count: 5",
        "token_type: bearer",
        "access_token_ttl: 3600",
    ],
)
def test_exact_lowercase_exempt_keys_untouched(exempt_line: str) -> None:
    redactor = Redactor(())
    assert redactor.text(exempt_line) == exempt_line
    assert not contains_unredacted_credential(exempt_line)


@pytest.mark.parametrize(
    "non_exempt",
    [
        "primary_key_secret: abc",
        "my_primary_key: abc",
        "cache_key_token: tok",
        "key_id: mykey",
        "access_key_id: myid123",
        "aws_access_key_id = awskey999",
    ],
)
def test_exempt_keys_do_not_match_prefix_suffix_or_key_id(non_exempt: str) -> None:
    redactor = Redactor(())
    assert contains_unredacted_credential(non_exempt)
    cleaned = redactor.text(non_exempt)
    assert REDACTED_TOKEN in cleaned
    assert not contains_unredacted_credential(cleaned)


def test_exemptions_never_bypass_extra_secrets_or_known_token_prefixes() -> None:
    redactor = Redactor((), extra_secrets=["secret_sentinel_99"])
    cases = [
        ("public_key: sk-abcde12345", "sk-abcde12345"),
        ("primary_key: ghp_1234567890abcdef1234", "ghp_1234567890abcdef1234"),
        ("foreign_key: AIzaSyA12345678901234567890", "AIzaSyA12345678901234567890"),
        ("sort_key: AKIA1234567890ABCDEF", "AKIA1234567890ABCDEF"),
        ("cache_key: secret_sentinel_99", "secret_sentinel_99"),
    ]
    for raw, secret in cases:
        assert contains_unredacted_credential(raw, extra_secrets=["secret_sentinel_99"])
        cleaned = redactor.text(raw)
        assert secret not in cleaned
        assert REDACTED_TOKEN in cleaned
        assert not contains_unredacted_credential(cleaned, extra_secrets=["secret_sentinel_99"])


def test_redaction_tracking_counts_lines_and_files() -> None:
    redactor = Redactor(())
    assert redactor.redacted_lines_count == 0
    assert redactor.redacted_files_count == 0

    redactor.text("safe = 1\nmax_tokens: 100\n", file_path="app/clean.py")
    assert redactor.redacted_lines_count == 0
    assert redactor.redacted_files_count == 0

    redactor.text("secret: abc\nok = 1\ndb_password = xyz\n", file_path="app/token.py")
    assert redactor.redacted_lines_count == 2
    assert redactor.redacted_files_count == 1

    # Same file redacted again adds lines but does not double-count file
    redactor.text("key_id: k123\n", file_path="app/token.py")
    assert redactor.redacted_lines_count == 3
    assert redactor.redacted_files_count == 1
    assert redactor.stats() == (3, 1)


@pytest.mark.parametrize(
    "raw",
    [
        "sk-abcde",
        "Authorization: Bearer real_tok",
        'password = "secret123"',
        "Bearer real_tok",
        "secret: abc123",
        "db_password = xyz",
    ],
)
def test_recheck_rejects_remaining_credentials(raw: str) -> None:
    assert contains_unredacted_credential(raw)
    assert not contains_unredacted_credential(Redactor(()).text(raw))


def test_recheck_matches_extra_secrets_and_partial_masks() -> None:
    assert contains_unredacted_credential("opaque value", ("", "opaque"))
    assert contains_unredacted_credential("password='[REDACTED]suffix'")
    assert contains_unredacted_credential("secret: [REDACTED]suffix")
    assert contains_unredacted_credential("api_key: [REDACTED]\napi_key: plaintext")
    assert contains_unredacted_credential("secret: [REDACTED]\nsecret: plaintext")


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

        def boom(_text: str, *, file_path: str | None = None) -> str:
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
