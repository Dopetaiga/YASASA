"""Unit tests for unified Fail-Closed security redaction boundary (redaction_v4)."""

from __future__ import annotations

import json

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
        ("aws-secret-access-key: supersecret123", "supersecret123"),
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
    ("raw", "secret"),
    [
        # P0-1: unquoted YAML/TOML values containing brackets, parens, commas, semicolons
        ("secret: my[weird]secret", "my[weird]secret"),
        ("secret: my(paren)secret", "my(paren)secret"),
        ("secret: foo,bar", "foo,bar"),
        ("secret: foo;bar", "foo;bar"),
        # P0-2: prefixed string literals without interpolation (lower & upper)
        ('secret = r"raw_secret_123"', "raw_secret_123"),
        ("secret = b'byte_secret_123'", "byte_secret_123"),
        ('secret = R"upper_raw_123"', "upper_raw_123"),
        ("secret = B'upper_byte_123'", "upper_byte_123"),
        ('secret = f"static_fstring_123"', "static_fstring_123"),
        ('secret = F"upper_static_123"', "upper_static_123"),
        # P0-2: numeric literals on non-exempt secret keys
        ("password = 12345678", "12345678"),
        ("db_password: 12345678", "12345678"),
        ("key_id: 1234567890123456", "1234567890123456"),
        ("access_key_id: 1234567890123456", "1234567890123456"),
        ("api_secret: 42", "42"),
        # P0-2: env fallback string literals
        ('password = os.environ.get("PW", "hardcoded_default_123")', "hardcoded_default_123"),
        ('password = os.getenv("PW", "hardcoded_default_123")', "hardcoded_default_123"),
        ('password = os.environ.get("PW") or "hardcoded_default_123"', "hardcoded_default_123"),
        ('const pw = process.env.PW || "hardcoded_default_123";', "hardcoded_default_123"),
        # P0-2: tightened env reference checks
        ("secret = os.environ.fake_secret123", "fake_secret123"),
        ("secret = getenv(real_secret)", "real_secret"),
        # P0-2: YAML colon with call-like value must NOT be skipped as function call
        ("secret: myfunc(real_secret)", "myfunc(real_secret)"),
    ],
)
def test_p0_1_and_p0_2_literal_bypasses_and_roundtrip(raw: str, secret: str) -> None:
    assert contains_unredacted_credential(raw), f"missed {raw!r}"
    cleaned = Redactor(()).text(raw)
    assert secret not in cleaned, f"{secret!r} leaked in {cleaned!r}"
    assert REDACTED_TOKEN in cleaned
    assert not contains_unredacted_credential(cleaned), f"roundtrip failed on {cleaned!r}"


@pytest.mark.parametrize("fp", ("app.py", "app.ts", "config.yaml", None))
@pytest.mark.parametrize(
    ("raw", "secret", "must_keep"),
    [
        ('password = os.environ.get("PW", "default123")', "default123", "PW"),
        ('password = os.environ.get("PW", default="secret123")', "secret123", "PW"),
        (
            'password = os.environ.get(\n    "PW", "multiline_default_123"\n)',
            "multiline_default_123",
            "PW",
        ),
        ('def f(password=os.environ.get("PW", "def123")):', "def123", "PW"),
        (
            'const k = process.env["API_KEY"] || "js_bracket_default_123";',
            "js_bracket_default_123",
            "API_KEY",
        ),
        (
            'const k = process.env?.API_KEY ?? "js_optchain_default_123";',
            "js_optchain_default_123",
            "API_KEY",
        ),
        ("const k = process.env.API_KEY || `bt_default_123`;", "bt_default_123", "API_KEY"),
        ("secret: ${ENV_VAR:-hardcoded_default_123}", "hardcoded_default_123", "ENV_VAR"),
        ("password = os.getenv(MY_VAR)", "MY_VAR", None),
        ("X-API-Key: sk_live_51abc1234567890", "sk_live_51abc1234567890", None),
        ("aws-secret-access-key: supersecret123", "supersecret123", None),
        ("db_pass: p@ss#word", "p@ss#word", None),
        ("db_pass: p@ss}word", "p@ss}word", None),
        ("const secret = `template with spaces 123`;", "template with spaces 123", None),
        ('secret = u"unicode_secret_123"', "unicode_secret_123", None),
        ('secret = """\nmy_multiline_secret_123\n"""', "my_multiline_secret_123", None),
    ],
)
def test_recheck_p0_p1_fixes_roundtrip_all_modes(
    fp: str | None, raw: str, secret: str, must_keep: str | None
) -> None:
    assert contains_unredacted_credential(raw, file_path=fp), f"missed ({fp}) {raw!r}"
    out = Redactor(()).text(raw, file_path=fp)
    assert secret not in out, f"{secret!r} leaked ({fp}) in {out!r}"
    if must_keep:
        assert must_keep in out, f"{must_keep!r} corrupted ({fp}) in {out!r}"
    assert REDACTED_TOKEN in out
    assert not contains_unredacted_credential(out, file_path=fp), f"rt fail ({fp}): {out!r}"


def test_p2_env_name_exclusions_and_code_structural_literals() -> None:
    redactor = Redactor(())
    for safe in (
        'cwd = os.getenv("PWD", "/tmp")',
        'tt = os.getenv("TOKEN_TYPE", "Bearer")',
        'mt = os.getenv("MAX_TOKENS", "4096")',
        "const secret = `prefix_${dynamic_val}`;",
        "secret: ${ENV_VAR}",
    ):
        assert redactor.text(safe, file_path="app.py") == safe
        assert not contains_unredacted_credential(safe, file_path="app.py")

    for structural in ("secret: [a, b]", 'secret: {"a": "b"}'):
        assert redactor.text(structural, file_path="app.py") == structural
        assert not contains_unredacted_credential(structural, file_path="app.py")

    # Secret list values and ${ENV:-default} in JSON
    assert json.loads(redactor.json_text('{"secret": ["val1", "val2", true, null]}')) == {
        "secret": [REDACTED_TOKEN, REDACTED_TOKEN, True, None]
    }
    assert json.loads(redactor.json_text('{"secret": "${ENV_VAR:-hardcoded_default_123}"}')) == {
        "secret": "${ENV_VAR:-[REDACTED]}"
    }
    assert json.loads(redactor.json_text('{"secret": ["os.environ[\\"PW\\"]", "lit_secret"]}')) == {
        "secret": ['os.environ["PW"]', REDACTED_TOKEN]
    }


def test_tool_dispatcher_to_gateway_redact_messages_end_to_end(tmp_path) -> None:
    from yasasa.tools import StagingFileSandbox, ToolDispatcher

    (tmp_path / "app").mkdir(parents=True)
    auth_file = tmp_path / "app" / "auth.py"
    auth_file.write_text(
        "\n".join(
            [
                "token = header_value",
                "client_secret: Optional[str] = None",
                'headers = {"x-api-key": api_key}',
                'password = "real_secret_value_123"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sandbox = StagingFileSandbox(tmp_path, {"app/auth.py"})
    settings = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="m")],
        cache_path=tmp_path / "cache.db",
    )
    with TieredModelGateway(settings, offline=True) as gw:
        dispatcher = ToolDispatcher(
            sandbox,
            redact_text=gw.redact_text,
            redact_file_text=lambda s, fp: gw.redact_text(s, file_path=fp),
            deduplicate=False,
        )
        out_read = dispatcher.execute_readonly(
            step_index=1,
            tool_call_id="c1",
            tool_name="read_file_lines",
            arguments={"file_path": "app/auth.py", "start_line": 1, "end_line": 4},
        )
        stats_after_turn1 = gw.redaction_stats()
        assert "app/auth.py" in dispatcher.redacted_files
        assert "real_secret_value_123" not in out_read.observation_json

        # Re-sending tool message through _redact_messages preserves code refs & does not inflate
        msgs = [{"role": "tool", "content": out_read.observation_json}]
        red1 = gw._redact_messages(msgs)
        red2 = gw._redact_messages(msgs)
        assert red1 == red2
        assert gw.redaction_stats() == stats_after_turn1
        payload = json.loads(red1[0]["content"])
        assert "token = header_value" in payload["content"]
        assert "client_secret: Optional[str] = None" in payload["content"]
        assert 'headers = {"x-api-key": api_key}' in payload["content"]
        assert "real_secret_value_123" not in payload["content"]

        # Bypassing ToolDispatcher: real secret in tool JSON is STILL redacted
        bypass = gw._redact_messages(
            [
                {
                    "role": "tool",
                    "content": json.dumps(
                        {"file_path": "app/auth.py", "content": 'password = "s3cr3t"'}
                    ),
                },
                {"role": "tool", "content": json.dumps({"secret": "abc123"})},
            ]
        )
        assert "s3cr3t" not in bypass[0]["content"]
        assert "abc123" not in bypass[1]["content"]

        # search_code and find_references preserve code refs and track redacted_files
        disp2 = ToolDispatcher(
            sandbox,
            redact_text=gw.redact_text,
            redact_file_text=lambda s, fp: gw.redact_text(s, file_path=fp),
            deduplicate=False,
        )
        sc_ok = disp2.execute_readonly(
            step_index=1,
            tool_call_id="sc1",
            tool_name="search_code",
            arguments={"query": "header_value"},
        )
        assert "token = header_value" in sc_ok.observation_json
        assert "app/auth.py" not in disp2.redacted_files

        sc_sec = disp2.execute_readonly(
            step_index=2,
            tool_call_id="sc2",
            tool_name="search_code",
            arguments={"query": "password"},
        )
        assert "real_secret_value_123" not in sc_sec.observation_json
        assert "app/auth.py" in disp2.redacted_files

        disp3 = ToolDispatcher(
            sandbox,
            redact_text=gw.redact_text,
            redact_file_text=lambda s, fp: gw.redact_text(s, file_path=fp),
            deduplicate=False,
        )
        fr_sec = disp3.execute_readonly(
            step_index=1,
            tool_call_id="fr1",
            tool_name="find_references",
            arguments={"symbol": "password"},
        )
        assert "real_secret_value_123" not in fr_sec.observation_json
        assert "app/auth.py" in disp3.redacted_files


def test_p0_1_redacted_terminators_preserve_delimiters() -> None:
    cases = [
        "secret: [REDACTED], other: 1",
        "secret: [REDACTED]; other: 1",
        "secret: [REDACTED]:",
        "func(secret=[REDACTED])",
    ]
    for safe in cases:
        assert Redactor(()).text(safe) == safe
        assert not contains_unredacted_credential(safe)
    for dirty in ("secret: [REDACTED]suffix", "secret: [REDACTED]extra, next: 1"):
        assert contains_unredacted_credential(dirty)
        cleaned = Redactor(()).text(dirty)
        assert "suffix" not in cleaned and "extra" not in cleaned
        assert not contains_unredacted_credential(cleaned)


def test_p0_3_preserves_newlines_dict_keys_prose_and_code_refs() -> None:
    # Bare English prose word 'authorization' must not be redacted or drop newlines
    prose = "Ensure authorization checks are enforced.\nValidate token expiry.\n"
    assert Redactor(()).text(prose) == prose
    assert not contains_unredacted_credential(prose)

    # Header dict / env / ref lines must keep quotes, keys, and newlines intact
    py_lines = "\n".join(
        [
            'headers = {"Authorization": f"Bearer {token}"}',
            'api_key = os.environ["OPENAI_API_KEY"]',
            'headers = {"x-api-key": api_key}',
            "token = header_value",
            "secret = self._secret",
            "access_token = reqToken",
            "client_secret: Optional[str]",
            "token_obj: AccessToken",
            "signing_key: RSAPrivateKey",
            "key_id: KeyId",
            "if token:",
            "    return pass_through",
            "elif secret:",
            "    raise ValueError('bad')",
            "secret = f'prefix_{dynamic_val}'",
            "secret = helper.load_value(cfg)",
            "return secret",
        ]
    )
    out = Redactor(()).text(py_lines, file_path="app/auth.py")
    assert out == py_lines
    assert len(out.splitlines()) == len(py_lines.splitlines())
    assert not contains_unredacted_credential(out, file_path="app/auth.py")


def test_p1_4_json_text_redacts_secret_keyed_values_and_escapes() -> None:
    redactor = Redactor(())
    for raw_json, leaked in (
        ('{"secret": "abc123"}', "abc123"),
        ('{"secret": "my\\"val"}', "my"),
        ('{"db_password": 12345678}', "12345678"),
        ('{"aws-secret-access-key": "supersecret99"}', "supersecret99"),
        ('{"key_id": 1234567890123456}', "1234567890123456"),
    ):
        cleaned = redactor.json_text(raw_json)
        decoded = json.loads(cleaned)
        val = next(iter(decoded.values()))
        assert val == REDACTED_TOKEN, f"expected [REDACTED] for {raw_json}, got {cleaned}"
        assert leaked not in cleaned

    # Safe JSON keys / env refs / exempt numeric keys stay untouched
    safe_json = (
        '{"primary_key":"user_id","max_tokens":4096,'
        '"password":"os.environ[\\"PW\\"]","token":"[REDACTED]"}'
    )
    assert redactor.json_text(safe_json) == safe_json


def test_fastmcp_server_auth_zero_drops_and_zero_roundtrip_failures() -> None:
    from pathlib import Path

    root = Path("/home/dopetaiga/.yasa-cache/oss_targets/fastmcp/fastmcp_slim/fastmcp/server/auth")
    if not root.is_dir():
        pytest.skip("fastmcp/server/auth fixture not present on this host")
    files = sorted(root.rglob("*.py"))
    assert len(files) >= 39
    redactor = Redactor(())
    for fp in files:
        rel = str(fp.relative_to(root))
        raw = fp.read_text(encoding="utf-8", errors="replace")
        out_fp = redactor.text(raw, file_path=rel)
        assert len(out_fp.splitlines()) == len(raw.splitlines()), f"line drop in {rel}"
        assert not contains_unredacted_credential(out_fp, file_path=rel), f"rt fail (fp) in {rel}"
        out_no_fp = redactor.text(raw)
        assert len(out_no_fp.splitlines()) == len(raw.splitlines()), f"line drop (nofp) in {rel}"
        assert not contains_unredacted_credential(out_no_fp), f"rt fail (nofp) in {rel}"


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

    redactor.text("secret: abc\nok = 1\ndb_password = xyz\n", file_path="app/config.yaml")
    assert redactor.redacted_lines_count == 2
    assert redactor.redacted_files_count == 1

    # Same file redacted again adds lines but does not double-count file
    redactor.text("key_id: k123\n", file_path="app/config.yaml")
    assert redactor.redacted_lines_count == 3
    assert redactor.redacted_files_count == 1
    assert redactor.stats() == (3, 1)

    # track_stats=False leaves counters unchanged
    redactor.text("secret: skip_stat\n", file_path="app/other.yaml", track_stats=False)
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

        def boom(_text: str, *, file_path: str | None = None, track_stats: bool = True) -> str:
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


def test_json_text_blocks_parent_file_path_bleed_and_untrusted_payload_override(tmp_path) -> None:
    redactor = Redactor(())
    nested_payload = json.dumps(
        {
            "file_path": "app.py",
            "hits": [
                {"snippet": "token = header_value"},
                {"file_path": "config.yaml", "snippet": "token = header_value"},
                {"file_path": None, "snippet": "token = header_value"},
            ],
        }
    )
    cleaned_tool = json.loads(
        redactor.json_text(nested_payload, track_stats=False, allow_payload_file_path=True)
    )
    assert cleaned_tool["hits"][0]["snippet"] == "token = header_value"
    assert cleaned_tool["hits"][1]["snippet"] == "token = [REDACTED]"
    assert cleaned_tool["hits"][2]["snippet"] == "token = [REDACTED]"

    crafted = json.dumps(
        {
            "file_path": "app.py",
            "content": (
                "password = unquoted_s3cr3t\n"
                "Authorization: Basic dXNlcjpwYXNz\n"
                "db_password: supersecret99"
            ),
        }
    )
    cleaned_default = json.loads(redactor.json_text(crafted, track_stats=False))
    assert "unquoted_s3cr3t" not in cleaned_default["content"]
    assert "dXNlcjpwYXNz" not in cleaned_default["content"]
    assert "supersecret99" not in cleaned_default["content"]

    settings = Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:3425/v1", model="m")],
        cache_path=tmp_path / "cache.db",
    )
    with TieredModelGateway(settings, sleep=lambda _: None) as gw:
        msgs = gw._redact_messages(
            [
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "tc1",
                            "type": "function",
                            "function": {"name": "noop", "arguments": crafted},
                        }
                    ],
                },
                {"role": "tool", "content": nested_payload},
            ]
        )
    args = json.loads(msgs[0]["tool_calls"][0]["function"]["arguments"])
    assert "unquoted_s3cr3t" not in args["content"]
    assert "dXNlcjpwYXNz" not in args["content"]
    assert "supersecret99" not in args["content"]
    tool_content = json.loads(msgs[1]["content"])
    assert tool_content["hits"][0]["snippet"] == "token = header_value"
    assert tool_content["hits"][1]["snippet"] == "token = [REDACTED]"


def test_json_text_preserves_locator_path_code_and_blocks_file_path_priority() -> None:
    redactor = Redactor(())
    locator_payload = json.dumps(
        {
            "ok": True,
            "summary": "token = prose_value",
            "snippets": [
                {
                    "path": "oauth_proxy/proxy.py",
                    "reason": "token = prose_value",
                    "code": "L0001: refresh_token=upstream_refresh_token",
                },
                {
                    "file_path": "config.yaml",
                    "path": "app.py",
                    "code": "token = header_value",
                },
            ],
        }
    )
    cleaned = json.loads(
        redactor.json_text(locator_payload, track_stats=False, allow_payload_file_path=True)
    )
    assert cleaned["summary"] == "token = [REDACTED]"
    assert cleaned["snippets"][0]["reason"] == "token = [REDACTED]"
    assert cleaned["snippets"][0]["code"] == "L0001: refresh_token=upstream_refresh_token"
    assert cleaned["snippets"][1]["code"] == "token = [REDACTED]"
