"""Synchronous OpenAI-compatible chat completions with standard tool calling & isolation guards."""

import re
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import Path
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ValidationError

from ..config import Endpoint, Settings
from ..models import combined_sha256
from ..runtime_diagnostics import emit, next_id
from .budget import BudgetTracker, Tier, Usage, estimate_messages_tokens
from .cache import CacheContext, GatewayCache, GatewayResponse
from .errors import BudgetExceededError, ModelGatewayError, SchemaValidationFailedError
from .redaction import REDACTION_POLICY_VERSION, Redactor

type Messages = list[dict[str, Any]]
_MAX_REPAIRS = 2
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def strip_markdown_fences(text: str) -> str:
    text = text.strip()
    match = re.fullmatch(r"(`{3,})(?:json)?\s*(.*?)\s*\1", text, re.IGNORECASE | re.DOTALL)
    return match[2] if match else text


def endpoint_trust_domain(endpoint: Endpoint) -> tuple[str, str, int]:
    """Normalized (scheme, hostname, port) for cross-trust-domain fallback enforcement."""
    parsed = urlsplit(str(endpoint.base_url))
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    default_port = 443 if scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    return scheme, host, port


def is_loopback_endpoint(endpoint: Endpoint) -> bool:
    scheme, host, _ = endpoint_trust_domain(endpoint)
    return scheme in {"http", "https"} and host in _LOOPBACK_HOSTS


def failure_class(reason: str) -> str:
    if reason.startswith("HTTP 5"):
        return "SERVER"
    if reason.endswith("_FORBIDDEN"):
        return "POLICY"
    return {
        "TIMEOUT": "TIMEOUT",
        "CONNECTION_ERROR": "CONNECTION",
        "HTTP 429": "RATE_LIMIT",
        "TRUNCATED_RESPONSE": "LENGTH",
        "EMPTY_RESPONSE": "EMPTY",
        "INVALID_REQUEST": "INVALID_ARGUMENT",
        "NON_JSON_RESPONSE": "PROTOCOL",
        "INVALID_RESPONSE": "PROTOCOL",
    }.get(reason, "OTHER")


@dataclass
class RequestTotals:
    requests: int = 0
    total_tokens: int = 0
    estimated: int = 0
    fallback: bool = False

    @property
    def usage_status(self) -> str:
        if not self.requests:
            return "none"
        if self.estimated:
            return "mixed" if self.estimated < self.requests else "estimated"
        return "actual"


class _EndpointFailure(Exception):
    def __init__(self, reason: str, *, retryable: bool = False):
        self.reason = reason
        self.retryable = retryable
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class ToolTurnResult:
    content: str
    tool_calls: list[dict[str, Any]]
    usage: Usage
    model_used: str
    endpoint_identity: str
    endpoint_index: int
    mixed_model: bool = False
    trust_domain: tuple[str, str, int] | None = None


def _read_envelope(
    response: httpx.Response, *, allow_tool_calls: bool = False
) -> tuple[object, str, list[dict[str, Any]], str, str | None]:
    """Read usage, content, and optional OpenAI tool_calls even on partial/error replies."""
    status = response.status_code
    error = ""
    if not response.is_success:
        error = f"HTTP {status}"
    if not response.content.strip():
        return None, "", [], error or "EMPTY_RESPONSE", None
    try:
        body = response.json()
    except (ValueError, RecursionError):
        return None, "", [], error or "NON_JSON_RESPONSE", None
    if not isinstance(body, dict):
        return None, "", [], error or "INVALID_RESPONSE", None
    choices = body.get("choices")
    choice = choices[0] if isinstance(choices, list) and choices else None
    if not isinstance(choice, dict):
        return body.get("usage"), "", [], error or "EMPTY_RESPONSE", None
    message = choice.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        content = ""
    raw_tool_calls = message.get("tool_calls") if isinstance(message, dict) else None
    tool_calls: list[dict[str, Any]] = []
    if allow_tool_calls and isinstance(raw_tool_calls, list):
        tool_calls = [tc for tc in raw_tool_calls if isinstance(tc, dict)]
    if choice.get("finish_reason") == "length":
        error = error or "TRUNCATED_RESPONSE"
    if not content.strip() and not (allow_tool_calls and tool_calls):
        error = error or "EMPTY_RESPONSE"
    finish = choice.get("finish_reason")
    if finish is not None and finish not in (
        "stop",
        "length",
        "tool_calls",
        "function_call",
        "content_filter",
    ):
        finish = "other"
    return body.get("usage"), content, tool_calls, error, finish


class TieredModelGateway:
    def __init__(
        self,
        settings: Settings,
        *,
        target: Path | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_retries: int = 2,
        timeout: float = 60.0,
        offline: bool = False,
    ):
        if max_retries < 0 or timeout <= 0:
            raise ValueError("Invalid retry count or timeout")
        # Keep credentials and redaction rules in sync if the caller reloads settings.
        settings = settings.model_copy(deep=True)
        self._routes = {"fast": settings.fast, "strong": settings.strong}
        self._redact = Redactor([*settings.fast, *settings.strong])
        self._totals: ContextVar[RequestTotals | None] = ContextVar("request_totals", default=None)
        self._max_output = settings.max_output_tokens
        self._allow_external_source_transfer = settings.allow_external_source_transfer
        self._offline = offline
        self._sleep = sleep
        self._max_retries = max_retries
        self._timeout = httpx.Timeout(timeout)
        self.budget = BudgetTracker(settings.max_llm_calls, settings.max_total_tokens)
        path = settings.cache_path_for(target) if target is not None else settings.cache_path
        self.cache = GatewayCache(path)
        self._transport = transport if transport is not None else httpx.HTTPTransport()

    @contextmanager
    def measure_requests(self) -> Iterator[RequestTotals]:
        totals = RequestTotals()
        token = self._totals.set(totals)
        try:
            yield totals
        finally:
            self._totals.reset(token)

    def close(self) -> None:
        self._transport.close()

    def __enter__(self) -> "TieredModelGateway":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @property
    def offline(self) -> bool:
        return self._offline

    def redact_text(
        self,
        text: str,
        *,
        file_path: str | None = None,
        track_stats: bool = True,
    ) -> str:
        return self._redact.text(text, file_path=file_path, track_stats=track_stats)

    def redaction_stats(self) -> tuple[int, int]:
        """Return (redacted_lines_count, redacted_files_count) recorded by gateway redactor."""
        return self._redact.stats()

    def redact_json_text(self, text: str) -> str:
        return self._redact.json_text(text)

    def routes_for_tier(self, tier: Tier) -> list[Endpoint]:
        return list(self._routes[tier])

    def endpoint_identity(self, endpoint: Endpoint) -> str:
        base = endpoint.public_dict()["base_url"]
        model = self._redact.text(endpoint.model)
        return f"{base}|{model}"

    def telemetry_fields(self) -> dict[str, object]:
        return self.budget.telemetry_fields() | self.cache.telemetry_fields()

    def _label(self, endpoint: Endpoint) -> str:
        url = endpoint.public_dict()["base_url"]
        return self._redact.text(f"{url} ({endpoint.model})")

    def _redact_messages(self, messages: Sequence[Mapping[str, Any]]) -> Messages:
        redacted: Messages = []
        for msg in messages:
            cleaned: dict[str, Any] = {}
            is_tool = msg.get("role") == "tool"
            for k, v in msg.items():
                if isinstance(v, str):
                    cleaned[k] = (
                        self._redact.json_text(
                            v,
                            track_stats=False,
                            allow_payload_file_path=True,
                        )
                        if k == "content" and is_tool
                        else self._redact.text(v)
                    )
                elif k == "tool_calls" and isinstance(v, list):
                    cleaned_calls = []
                    for tc in v:
                        if not isinstance(tc, Mapping):
                            continue
                        tc_copy = dict(tc)
                        fn = tc_copy.get("function")
                        if isinstance(fn, Mapping):
                            fn_copy = dict(fn)
                            if isinstance(fn_copy.get("arguments"), str):
                                fn_copy["arguments"] = self._redact.json_text(fn_copy["arguments"])
                            tc_copy["function"] = fn_copy
                        cleaned_calls.append(tc_copy)
                    cleaned[k] = cleaned_calls
                else:
                    cleaned[k] = v
            redacted.append(cleaned)
        return redacted

    def _request(
        self,
        endpoint: Endpoint,
        messages: Messages,
        params: dict[str, Any],
        *,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
    ) -> httpx.Request:
        url = httpx.URL(str(endpoint.base_url))
        url = url.copy_with(path=url.path.rstrip("/") + "/chat/completions", fragment=None)
        url = url.copy_merge_params({k: v.get_secret_value() for k, v in endpoint.params.items()})
        headers = httpx.Headers({k: v.get_secret_value() for k, v in endpoint.headers.items()})
        if endpoint.api_key:
            headers["Authorization"] = f"Bearer {endpoint.api_key.get_secret_value()}"
        body: dict[str, Any] = {"model": endpoint.model, "messages": messages, **params}
        if endpoint.reasoning_effort is not None:
            body["reasoning_effort"] = endpoint.reasoning_effort
        if tools:
            body["tools"] = list(tools)
            if tool_choice is not None:
                body["tool_choice"] = tool_choice
        return httpx.Request(
            "POST",
            url,
            headers=headers,
            json=body,
            extensions={"timeout": self._timeout.as_dict()},
        )

    def _send(
        self,
        tier: Tier,
        endpoint: Endpoint,
        messages: Messages,
        params: dict[str, Any],
        *,
        retry_index: int = 0,
        call_id: int,
        fallback_index: int,
        contains_source: bool = True,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
        allow_tool_calls: bool = False,
    ) -> tuple[str, list[dict[str, Any]], Usage]:
        # 1. Hard transport-layer offline lock (before any budget reservation or network I/O)
        if self._offline:
            raise _EndpointFailure("OFFLINE_MODE_FORBIDDEN", retryable=False)

        # 2. Explicit non-loopback source transfer authorization check per actual target endpoint
        if (
            contains_source
            and not self._allow_external_source_transfer
            and not is_loopback_endpoint(endpoint)
        ):
            raise _EndpointFailure("EXTERNAL_SOURCE_TRANSFER_FORBIDDEN", retryable=False)

        # 3. Fail-Closed outbound redaction (terminating: never fallback or retry on failure)
        safe_messages = self._redact_messages(messages)

        try:
            request = self._request(
                endpoint,
                safe_messages,
                params,
                tools=tools,
                tool_choice=tool_choice,
            )
        except (ValueError, httpx.InvalidURL):
            raise _EndpointFailure("INVALID_REQUEST") from None

        prompt_tokens = estimate_messages_tokens(safe_messages, tools)
        usage = Usage.from_response(None, prompt_tokens, "")
        finish = None
        failure = "OTHER"
        reserved = self.budget.reserve(prompt_tokens, int(params["max_tokens"]))
        try:
            # Client.send logs full URLs at INFO, including private query parameters.
            # Use the transport directly and close streaming responses on every path.
            with closing(self._transport.handle_request(request)) as response:
                response.read()
                raw_usage, content, tool_calls, error, finish = _read_envelope(
                    response, allow_tool_calls=allow_tool_calls
                )
                usage = Usage.from_response(
                    raw_usage,
                    prompt_tokens,
                    tool_calls if (allow_tool_calls and tool_calls) else content,
                )
                if error:
                    failure = failure_class(error)
                    status = response.status_code
                    raise _EndpointFailure(error, retryable=status == 429 or 500 <= status < 600)
                failure = None
                usage = replace(usage, is_retry=retry_index > 0)
                return content, tool_calls, usage
        except httpx.TimeoutException:
            failure = "TIMEOUT"
            raise _EndpointFailure("TIMEOUT", retryable=True) from None
        except (httpx.TransportError, OSError):
            failure = "CONNECTION"
            raise _EndpointFailure("CONNECTION_ERROR", retryable=True) from None
        except httpx.HTTPError:
            failure = "PROTOCOL"
            raise _EndpointFailure("INVALID_RESPONSE") from None
        finally:
            if retry_index and not usage.is_retry:
                usage = replace(usage, is_retry=True)
            self.budget.settle(tier, reserved, usage)
            if (totals := self._totals.get()) is not None:
                totals.requests += 1
                totals.total_tokens += usage.total_tokens
                totals.estimated += int(usage.estimated)
                totals.fallback |= fallback_index > 0
            emit(
                "requests",
                call_id=call_id,
                tier=tier,
                retry_index=retry_index,
                fallback_index=fallback_index,
                max_output_tokens=params["max_tokens"],
                finish_reason=finish,
                failure_class=failure,
                prompt_tokens=usage.prompt_tokens,
                total_tokens=usage.total_tokens,
                usage_status="estimated" if usage.estimated else "actual",
                cached_tokens=usage.cached_tokens,
            )

    def _send_with_retries(
        self,
        tier: Tier,
        endpoint: Endpoint,
        messages: Messages,
        params: dict[str, Any],
        *,
        call_id: int,
        fallback_index: int,
        contains_source: bool = True,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any = None,
        allow_tool_calls: bool = False,
    ) -> tuple[str, list[dict[str, Any]], Usage]:
        attempt = 0
        while True:
            try:
                return self._send(
                    tier,
                    endpoint,
                    messages,
                    params,
                    call_id=call_id,
                    retry_index=attempt,
                    fallback_index=fallback_index,
                    contains_source=contains_source,
                    tools=tools,
                    tool_choice=tool_choice,
                    allow_tool_calls=allow_tool_calls,
                )
            except _EndpointFailure as error:
                if not error.retryable or attempt >= self._max_retries:
                    raise
                self._sleep(0.5 * 2**attempt)
                attempt += 1

    def check_connectivity(self, tier: Tier) -> list[tuple[str, bool, str]]:
        results = []
        for endpoint in self._routes[tier]:
            label = self._label(endpoint)
            try:
                self._send(
                    tier,
                    endpoint,
                    [{"role": "user", "content": "Reply OK"}],
                    {"max_tokens": min(self._max_output, 16)},
                    call_id=next_id("call"),
                    fallback_index=0,
                    contains_source=False,
                )
            except (_EndpointFailure, BudgetExceededError) as error:
                results.append((label, False, error.reason))
            else:
                results.append((label, True, "OK"))
        return results

    def matching_endpoints_for_domain(
        self,
        tier: Tier,
        trust_domain: tuple[str, str, int] | None,
    ) -> list[Endpoint]:
        routes = self._routes[tier]
        if trust_domain is None:
            return list(routes)
        return [ep for ep in routes if endpoint_trust_domain(ep) == trust_domain]

    def effective_output_limit(self, max_output_tokens: int | None = None) -> int:
        limit = self._max_output if max_output_tokens is None else max_output_tokens
        if type(limit) is not int or limit <= 0:
            raise ValueError("max_output_tokens must be a positive integer")
        return limit

    def call_with_tools(
        self,
        tier: Tier,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Mapping[str, Any]],
        *,
        tool_choice: Any = "auto",
        max_output_tokens: int | None = None,
        temperature: float | None = None,
        pinned_endpoint_index: int | None = None,
        required_trust_domain: tuple[str, str, int] | None = None,
    ) -> ToolTurnResult:
        """Send one OpenAI Chat Completions turn with tools and trust-domain isolation."""
        limit = self.effective_output_limit(max_output_tokens)
        params: dict[str, Any] = {"max_tokens": limit}
        if temperature is not None:
            if not 0 <= temperature <= 2:
                raise ValueError("temperature must be between 0 and 2")
            params["temperature"] = temperature

        routes = self._routes[tier]
        if not routes:
            raise ModelGatewayError(f"No endpoints configured for tier '{tier}'", ())

        has_multiturn_history = any(m.get("role") in {"assistant", "tool"} for m in messages)
        if pinned_endpoint_index is not None:
            if not 0 <= pinned_endpoint_index < len(routes):
                raise ValueError(f"Invalid pinned_endpoint_index: {pinned_endpoint_index}")
            pinned = routes[pinned_endpoint_index]
            pinned_domain = endpoint_trust_domain(pinned)
            if required_trust_domain is not None and pinned_domain != required_trust_domain:
                raise ValueError("pinned_endpoint_index violates required_trust_domain")
            candidate_indices = [
                pinned_endpoint_index,
                *(
                    idx
                    for idx, ep in enumerate(routes)
                    if idx != pinned_endpoint_index and endpoint_trust_domain(ep) == pinned_domain
                ),
            ]
        elif required_trust_domain is not None:
            candidate_indices = [
                idx
                for idx, ep in enumerate(routes)
                if endpoint_trust_domain(ep) == required_trust_domain
            ]
        elif has_multiturn_history:
            primary_domain = endpoint_trust_domain(routes[0])
            candidate_indices = [
                idx for idx, ep in enumerate(routes) if endpoint_trust_domain(ep) == primary_domain
            ]
        else:
            candidate_indices = list(range(len(routes)))

        if not candidate_indices:
            raise ModelGatewayError(
                f"No endpoints configured for tier '{tier}' matching required trust domain",
                (),
            )

        failures: list[tuple[str, str]] = []
        msg_list = [dict(m) for m in messages]
        call_id = next_id("call")
        for fallback_index, idx in enumerate(candidate_indices):
            endpoint = routes[idx]
            try:
                content, tool_calls, usage = self._send_with_retries(
                    tier,
                    endpoint,
                    msg_list,
                    params,
                    call_id=call_id,
                    fallback_index=fallback_index,
                    contains_source=True,
                    tools=tools,
                    tool_choice=tool_choice,
                    allow_tool_calls=True,
                )
            except _EndpointFailure as error:
                failures.append((self._label(endpoint), error.reason))
                continue

            return ToolTurnResult(
                content=content,
                tool_calls=tool_calls,
                usage=usage,
                model_used=self._redact.text(endpoint.model),
                endpoint_identity=self.endpoint_identity(endpoint),
                endpoint_index=idx,
                mixed_model=(pinned_endpoint_index is not None and idx != pinned_endpoint_index),
                trust_domain=endpoint_trust_domain(endpoint),
            )

        raise ModelGatewayError(f"All allowed endpoints failed for tier '{tier}'", failures)

    def persist_structured_cache(
        self,
        cache_key: str,
        data: BaseModel,
        usage: Usage,
    ) -> None:
        """Redact, re-validate, and persist a post-verification structured payload."""
        serialized = data.model_dump_json(by_alias=True)
        clean = self._redact.json_text(serialized)
        try:
            type(data).model_validate_json(clean, strict=True)
        except ValidationError as error:
            self.cache.invalid_write("CRITIC", error)
            return
        self.cache.store_validated(cache_key, clean, usage, stage="CRITIC")

    def call_structured[T: BaseModel](
        self,
        tier: Tier,
        prompt: str,
        schema: type[T],
        cache_context: CacheContext | None = None,
        *,
        max_output_tokens: int | None = None,
        temperature: float | None = None,
        repair_feedback: str | None = None,
        extra_cache_parts: Mapping[str, Any] | None = None,
        store_in_cache: bool = True,
    ) -> GatewayResponse[T]:
        """Omit cache_context for uncached calls. Supply target when auditing a directory."""
        limit = self.effective_output_limit(max_output_tokens)
        params: dict[str, Any] = {"max_tokens": limit}
        if temperature is not None:
            if not 0 <= temperature <= 2:
                raise ValueError("temperature must be between 0 and 2")
            params["temperature"] = temperature
        messages: Messages = [{"role": "user", "content": self._redact.text(prompt)}]
        if repair_feedback:
            messages.append({"role": "user", "content": self._redact.text(repair_feedback)})

        if not self._routes[tier]:
            raise ModelGatewayError(f"No endpoints configured for tier '{tier}'", ())

        failures: list[tuple[str, str]] = []
        repairs = 0
        call_id = next_id("call")
        for ep_idx, endpoint in enumerate(self._routes[tier]):
            model = self._redact.text(endpoint.model)
            ep_identity = self.endpoint_identity(endpoint)
            eff_params = dict(params)
            if endpoint.reasoning_effort is not None:
                eff_params["reasoning_effort"] = endpoint.reasoning_effort
            while True:
                key = None
                if cache_context is not None:
                    cache_inputs: list[Any] = [messages, eff_params, REDACTION_POLICY_VERSION]
                    if extra_cache_parts:
                        cache_inputs.append(dict(extra_cache_parts))
                    key = cache_context.key(ep_identity, combined_sha256(*cache_inputs))
                    cached = self.cache.get(key, schema, model, stage=cache_context.stage)
                    if cached is not None:
                        return cached
                try:
                    content, _, usage = self._send_with_retries(
                        tier,
                        endpoint,
                        messages,
                        params,
                        call_id=call_id,
                        fallback_index=ep_idx,
                        contains_source=True,
                    )
                except _EndpointFailure as error:
                    failures.append((self._label(endpoint), error.reason))
                    break

                raw = strip_markdown_fences(content)
                try:
                    data = schema.model_validate_json(raw, strict=True)
                    # Validate the serialized public form too if scrubbing changed it.
                    serialized = data.model_dump_json(by_alias=True)
                    clean = self._redact.json_text(serialized)
                    if clean != serialized:
                        data = schema.model_validate_json(clean, strict=True)
                except ValidationError as error:
                    details = error.errors(
                        include_input=False, include_context=False, include_url=False
                    )
                    feedback = self._redact.text(str(details))[:2000]
                    if repairs == _MAX_REPAIRS:
                        raise SchemaValidationFailedError(
                            feedback, (*failures, (self._label(endpoint), "INVALID_SCHEMA"))
                        ) from None
                    repairs += 1
                    call_id = next_id("call")
                    messages.append({"role": "assistant", "content": self._redact.json_text(raw)})
                    messages.append(
                        {
                            "role": "user",
                            "content": f"Fix the JSON to match the required schema:\n{feedback}",
                        }
                    )
                    continue

                if store_in_cache and key is not None:
                    self.cache.store_validated(key, clean, usage, stage=cache_context.stage)
                return GatewayResponse(
                    data,
                    model,
                    False,
                    usage.prompt_tokens,
                    usage.completion_tokens,
                    usage.total_tokens,
                    usage.estimated,
                    cache_key=key,
                    used_fallback=(ep_idx > 0),
                )

        raise ModelGatewayError(f"All endpoints failed for tier '{tier}'", failures)
