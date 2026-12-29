import hashlib
import json
import logging
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from pydantic import BaseModel

from yasasa.config import Endpoint, Settings
from yasasa.gateway import (
    REDACTION_POLICY_VERSION,
    CacheContext,
    ModelGatewayError,
    SchemaValidationFailedError,
    TieredModelGateway,
    compute_finding_rule_hash,
)
from yasasa.models import NormalizedFinding, combined_sha256, json_sha256
from yasasa.runner.staging import create_staging_view


class Reply(BaseModel):
    answer: str


CTX = CacheContext("repo", "rules", "item", "stage", "template", "1.0")
PRIMARY = Endpoint(base_url="http://localhost/v1", model="first")
BACKUP = Endpoint(base_url="http://localhost/v1", model="second")


def response(answer: str = "ok") -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps({"answer": answer})}}],
            "usage": {"total_tokens": 9, "prompt_tokens": 6, "completion_tokens": 3},
        },
    )


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        fast=[PRIMARY], cache_path=tmp_path / "cache" / "gateway.db", max_output_tokens=100
    )


def test_canonical_key_and_resuming_on_disk_without_budget(settings: Settings) -> None:
    with TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response())) as first:
        result = first.call_structured("fast", "hello", Reply, CTX)
        assert not result.cache_hit
        assert first.telemetry_fields()["cache_misses"] == 1

    prompt_hash = combined_sha256(
        [{"role": "user", "content": "hello"}], {"max_tokens": 100}, REDACTION_POLICY_VERSION
    )
    expected = combined_sha256(
        "repo",
        "rules",
        "item",
        "stage",
        "template",
        "http://localhost/v1|first",
        prompt_hash,
        "1.0",
    )
    with closing(sqlite3.connect(settings.cache_path)) as db:
        assert db.execute("SELECT key FROM gateway_cache").fetchall() == [(expected,)]

    settings.max_total_tokens = settings.max_llm_calls = 0
    with TieredModelGateway(
        settings, transport=httpx.MockTransport(lambda _: pytest.fail("unexpected request"))
    ) as second:
        hit = second.call_structured("fast", "hello", Reply, CTX)
        assert hit == replace(result, cache_hit=True)
        assert isinstance(hit.data, Reply)
        assert second.telemetry_fields() == {
            "llm_calls_used": 0,
            "llm_calls_limit": 0,
            "tokens_by_tier": {},
            "usage_status": "none",
            "budget_tripped": False,
            "cache_hits": 1,
            "cache_misses": 0,
        }


@pytest.mark.parametrize("field", CacheContext.__dataclass_fields__)
def test_context_changes_miss(settings: Settings, field: str) -> None:
    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response()))
    gateway.call_structured("fast", "hello", Reply, CTX)
    changed = replace(CTX, **{field: "changed"})
    assert not gateway.call_structured("fast", "hello", Reply, changed).cache_hit
    assert gateway.cache.cache_misses == gateway.budget.llm_calls_used == 2


def test_prompt_feedback_and_generation_parameters(settings: Settings) -> None:
    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response()))
    gateway.call_structured("fast", "hello", Reply, CTX)
    gateway.call_structured("fast", "new", Reply, CTX)
    gateway.call_structured("fast", "hello", Reply, CTX, temperature=0.1)
    gateway.call_structured("fast", "hello", Reply, CTX, max_output_tokens=90)
    gateway.call_structured("fast", "hello", Reply, CTX, repair_feedback="fix")
    assert gateway.budget.llm_calls_used == gateway.cache.cache_misses == 5
    assert gateway.call_structured("fast", "hello", Reply, CTX, repair_feedback="fix").cache_hit


def test_cache_follows_actual_model_including_fallback(settings: Settings) -> None:
    calls = []

    def handle(request: httpx.Request) -> httpx.Response:
        model = json.loads(request.content)["model"]
        calls.append(model)
        if model == "first":
            return httpx.Response(503)
        return response(model)

    settings.fast = [PRIMARY, BACKUP]
    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(handle), max_retries=0)
    result = gateway.call_structured("fast", "hello", Reply, CTX)
    assert result.model_used == result.data.answer == "second"
    assert gateway.call_structured("fast", "hello", Reply, CTX).cache_hit
    assert calls == ["first", "second", "first"]
    settings.fast = [PRIMARY]
    restored = TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response()))
    assert not restored.call_structured("fast", "hello", Reply, CTX).cache_hit
    settings.fast = [BACKUP]
    switched = TieredModelGateway(settings, transport=httpx.MockTransport(handle))
    assert switched.call_structured("fast", "hello", Reply, CTX).data.answer == "second"
    assert switched.budget.llm_calls_used == 0


@pytest.mark.parametrize("git_metadata", [True, False])
def test_filtered_staging_bytes_drive_cache(
    settings: Settings, tmp_path: Path, git_metadata: bool
) -> None:
    repo = tmp_path / "target"
    repo.mkdir()
    source = repo / "source.py"
    source.write_bytes(b"original")
    excluded = ["docs", ".yasa-cache"]
    if git_metadata:
        excluded.append(".git")
    for name in excluded:
        (repo / name).mkdir()
        (repo / name / "HEAD").write_bytes(b"unchanged")

    gateway = TieredModelGateway(
        settings, target=repo, transport=httpx.MockTransport(lambda _: response())
    )

    def run() -> bool:
        with create_staging_view(repo) as view:
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            assert view.repo_fingerprint == json_sha256([["source.py", digest]])
            ctx = replace(CTX, repo_fingerprint=view.repo_fingerprint)
            return gateway.call_structured("fast", "hello", Reply, ctx).cache_hit

    assert not run()
    for name in excluded:
        (repo / name / "HEAD").write_bytes(b"ignored")
    assert run()
    source.write_bytes(b"local changes")
    assert not run()


def test_target_cannot_contain_cache(settings: Settings, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outside"):
        TieredModelGateway(settings, target=tmp_path)
    assert not settings.cache_path.exists()


def test_failures_preserve_prior_rows_and_do_not_cache_invalid_results(settings: Settings) -> None:
    responses = iter(
        [
            response(),
            httpx.Response(503),
            httpx.Response(200, json={"choices": [{"finish_reason": "length"}]}),
            *[
                httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})
                for _ in range(3)
            ],
        ]
    )
    gateway = TieredModelGateway(
        settings, transport=httpx.MockTransport(lambda _: next(responses)), max_retries=0
    )
    gateway.call_structured("fast", "ok", Reply, CTX)
    before = settings.cache_path.read_bytes()
    with pytest.raises(ModelGatewayError, match="503"):
        gateway.call_structured("fast", "busy", Reply, CTX)
    with pytest.raises(ModelGatewayError, match="TRUNCATED"):
        gateway.call_structured("fast", "short", Reply, CTX)
    with pytest.raises(SchemaValidationFailedError):
        gateway.call_structured("fast", "invalid", Reply, CTX)
    assert settings.cache_path.read_bytes() == before
    assert gateway.call_structured("fast", "ok", Reply, CTX).cache_hit


def test_repair_uses_its_own_key(settings: Settings) -> None:
    answers = iter(["bad", "good", "bad", "different", "good"])

    def handle(_: httpx.Request) -> httpx.Response:
        content = next(answers)
        if content == "good":
            return response()
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(handle))
    assert not gateway.call_structured("fast", "hello", Reply, CTX).cache_hit
    assert gateway.call_structured("fast", "hello", Reply, CTX).cache_hit
    assert not gateway.call_structured("fast", "hello", Reply, CTX).cache_hit
    assert gateway.budget.llm_calls_used == 5


def test_credentials_never_persist_even_when_echoed(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    settings.allow_external_source_transfer = True
    settings.fast = [
        Endpoint(
            base_url="https://example.org/v1?private=url-secret",
            model="first",
            api_key="key-secret",
            headers={"X-Private": "header-secret"},
            params={"custom-query": "query-secret"},
        )
    ]

    def handle(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer key-secret"
        assert request.headers["X-Private"] == "header-secret"
        assert request.url.params["custom-query"] == "query-secret"
        assert b"secret" not in request.content
        return response(
            "Authorization: Bearer key-secret, X-Private: header-secret, "
            "custom-query=query-secret, url-secret, "
            "api_key=unconfigured-secret"
        )

    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(handle))
    result = gateway.call_structured("fast", "say key-secret", Reply, CTX)
    assert "[REDACTED]" in result.data.answer
    assert gateway.call_structured("fast", "say [REDACTED]", Reply, CTX).cache_hit
    raw = settings.cache_path.read_bytes() + caplog.text.encode() + repr(result).encode()
    for forbidden in (
        b"secret",
        b"Authorization",
        b"Bearer",
        b"X-Private",
        b"custom-query",
        b"api_key",
    ):
        assert forbidden not in raw


def test_cache_hit_revalidates_stored_json(settings: Settings) -> None:
    gateway = TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response()))
    gateway.call_structured("fast", "hello", Reply, CTX)
    with closing(sqlite3.connect(settings.cache_path)) as db, db:
        db.execute("UPDATE gateway_cache SET data = ?", ('{"answer":7}',))
    retried = gateway.call_structured("fast", "hello", Reply, CTX)
    assert retried.data.answer == "ok" and not retried.cache_hit
    assert gateway.cache.cache_misses == gateway.budget.llm_calls_used == 2
    assert gateway.call_structured("fast", "hello", Reply, CTX).cache_hit


def test_key_rotation_does_not_change_prompt_digest(settings: Settings) -> None:
    settings.allow_external_source_transfer = True
    for index, secret in enumerate(("first-secret", "new-secret")):
        settings.fast = [Endpoint(base_url="https://example.org/v1", model="first", api_key=secret)]
        gateway = TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response()))
        reply = gateway.call_structured("fast", f"hello {secret}", Reply, CTX)
        assert reply.cache_hit == (index == 1)
        assert b"secret" not in settings.cache_path.read_bytes()


def test_finding_rule_hash_incremental_and_ambiguous_fallback(settings: Settings) -> None:
    base_rules = [
        {
            "checkerIds": ["taint_flow_python_input"],
            "sinks": {
                "FuncCallTaintSink": [
                    {"fsig": "os.system", "args": [0], "attribute": "CWE-78:CommandInjection"},
                    {"fsig": "open", "args": [0], "attribute": "CWE-22:PathTraversal"},
                ]
            },
        }
    ]
    evolved_rules = [
        {
            "checkerIds": ["taint_flow_python_input"],
            "sinks": {
                "FuncCallTaintSink": [
                    *base_rules[0]["sinks"]["FuncCallTaintSink"],
                    {
                        "fsig": "shell_exec_tool",
                        "args": [0],
                        "attribute": "CWE-78:CommandInjection",
                    },
                ]
            },
        }
    ]
    finding = NormalizedFinding(
        finding_id="1111222233334444",
        checker_id="taint_flow_python_input",
        rule_name="CWE-78:CommandInjection",
        sink_rule="os.system",
        cwe_tag="CWE-78:CommandInjection",
        entrypoint_file="app/routes.py",
        entrypoint_func="ping",
        entrypoint_attr="HTTP",
        sink_file="app/helper.py",
        sink_line=5,
        hops=[],
    )
    h1 = compute_finding_rule_hash(finding, base_rules, "bundle-v1")
    h2 = compute_finding_rule_hash(finding, evolved_rules, "bundle-v2")
    assert h1 == h2
    assert h1 != "bundle-v1"

    # Missing sink_rule -> safely falls back to full bundle hash!
    no_sink = finding.model_copy(update={"sink_rule": None})
    assert compute_finding_rule_hash(no_sink, base_rules, "bundle-v1") == "bundle-v1"
    assert compute_finding_rule_hash(no_sink, evolved_rules, "bundle-v2") == "bundle-v2"

    # Duplicate/ambiguous fsig across merged rules -> safely falls back to full bundle hash!
    ambig_rules = [
        {
            "checkerIds": ["taint_flow_python_input"],
            "sinks": {
                "FuncCallTaintSink": [
                    {"fsig": "os.system", "args": [0], "attribute": "CWE-78:CommandInjection"},
                    {"fsig": "os.system", "args": [1], "attribute": "CWE-78:CommandInjection"},
                ]
            },
        }
    ]
    assert compute_finding_rule_hash(finding, ambig_rules, "bundle-ambig") == "bundle-ambig"

    # Verify cache hit persists across unrelated rule addition using finding_rule_hash
    ctx1 = CacheContext("repo", h1, finding.finding_id, "CRITIC", "pb", "1.1")
    ctx2 = CacheContext("repo", h2, finding.finding_id, "CRITIC", "pb", "1.1")
    gw = TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: response("ok")))
    assert not gw.call_structured("fast", "slice", Reply, ctx1).cache_hit
    assert gw.call_structured("fast", "slice", Reply, ctx2).cache_hit
    assert gw.budget.llm_calls_used == 1


def test_cache_corruption_and_prewrite_are_distinct(settings, monkeypatch):
    from yasasa.gateway.budget import Usage
    from yasasa.runtime_diagnostics import DiagnosticsCollector, capture
    from yasasa.security import RedactionError

    buffer = DiagnosticsCollector("audit")
    usage = Usage(1, 1, 2, False)
    with (
        capture(buffer),
        TieredModelGateway(settings, transport=httpx.MockTransport(lambda _: pytest.fail())) as gw,
    ):
        cache = gw.cache
        cache.store_validated("secret-key", "{", usage)
        assert cache.get("secret-key", Reply, "model") is None
        assert cache.get("absent", Reply, "model") is None
        cache.exclude()
        assert (cache.cache_misses, cache.read_invalid, cache.excluded) == (2, 1, 1)
        cache.store_validated("secret-key", '{"answer":"old"}', usage)
        monkeypatch.setattr(gw._redact, "json_text", lambda _: '{"answer":true}')
        gw.persist_structured_cache("secret-key", Reply(answer="secret answer"), usage)
        assert cache.write_invalid == 1
        assert cache.get("secret-key", Reply, "model").data.answer == "old"

        def fail(_):
            raise RedactionError()

        monkeypatch.setattr(gw._redact, "json_text", fail)
        with pytest.raises(RedactionError):
            gw.persist_structured_cache("secret-key", Reply(answer="secret answer"), usage)
    result = buffer.build("0" * 16, 0, 0)
    assert [e.event for e in result.cache_events] == [
        "STORED",
        "READ_INVALID",
        "MISS",
        "EXCLUDED",
        "STORED",
        "WRITE_INVALID",
        "HIT",
    ]
    assert [e.error_class for e in result.cache_events if e.error_class] == [
        "invalid_json",
        "schema",
    ]
    assert "secret" not in result.model_dump_json()


def test_fallback_retry_and_repair_settlements(settings):
    from yasasa.eval.baselines import RunBudgetLedger
    from yasasa.runtime_diagnostics import DiagnosticsCollector, capture

    settings.fast = [PRIMARY, BACKUP]
    replies = iter(
        [
            httpx.ReadTimeout("private"),
            httpx.Response(429),
            httpx.Response(
                200,
                json={
                    "choices": [{"finish_reason": "unknown private", "message": {"content": "{}"}}]
                },
            ),
            httpx.Response(
                200,
                json={
                    "choices": [
                        {"finish_reason": "stop", "message": {"content": '{"answer":"ok"}'}}
                    ],
                    "usage": {
                        "total_tokens": 10,
                        "prompt_tokens": 8,
                        "prompt_tokens_details": {"cached_tokens": 0},
                    },
                },
            ),
        ]
    )

    def handler(_):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    buffer = DiagnosticsCollector("audit")
    with (
        capture(buffer),
        TieredModelGateway(
            settings, transport=httpx.MockTransport(handler), sleep=lambda _: None, max_retries=1
        ) as gw,
    ):
        ledger = RunBudgetLedger(gw)
        start = ledger.cursor()
        assert gw.call_structured("fast", "private", Reply).used_fallback
        assert gw.budget.llm_calls_used == 4
        used = ledger.slice_since(start)
        assert (used.retries, used.known_cache_requests, used.cached_tokens) == (1, 1, 0)
        assert ledger.slice_since(ledger.cursor()).cached_tokens is None
    rows = buffer.build("0" * 16, 0, 0).requests
    assert [(r.call_id, r.fallback_index, r.retry_index) for r in rows] == [
        (1, 0, 0),
        (1, 0, 1),
        (1, 1, 0),
        (2, 1, 0),
    ]
    assert [r.finish_reason for r in rows] == [None, None, "other", "stop"]
    assert [r.failure_class for r in rows] == ["TIMEOUT", "RATE_LIMIT", None, None]
    assert all(r.session_id is None and r.max_output_tokens == 100 for r in rows)
    assert sum(r.total_tokens for r in rows) == used.total_tokens
