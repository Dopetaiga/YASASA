"""Independent 1.0 metadata attachment. No dependencies on the execution stack."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import count
from pathlib import Path
from typing import Annotated, Literal, Self, get_args, get_origin

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt, PositiveInt, model_validator

from .security import RedactionError, Redactor, contains_unredacted_credential

MAX_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 4096
FILENAME = "runtime_diagnostics.json"
Id = Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Count = NonNegativeInt
Termination = Literal[
    "SUBMITTED",
    "MAX_STEPS_EXCEEDED",
    "VERIFIER_FAILED",
    "BUDGET_EXCEEDED",
    "PROTOCOL_ERROR",
    "GATEWAY_ERROR",
]
Failure = Literal[
    "NO_SAME_DOMAIN",
    "INVALID_ARGUMENT",
    "POLICY",
    "TIMEOUT",
    "CONNECTION",
    "RATE_LIMIT",
    "SERVER",
    "EMPTY",
    "LENGTH",
    "PROTOCOL",
    "MAX_STEPS",
    "BUDGET",
    "VERIFIER",
    "OTHER",
]
UsageSource = Literal["actual", "estimated", "mixed", "none"]
Reason = Literal[
    "LINE_LIMIT", "CHAR_LIMIT", "ENVELOPE_LIMIT", "ITEM_LIMIT", "TURN_LIMIT", "RESOURCE_LIMIT"
]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Session(_Record):
    session_id: Count
    finding_id: Id
    cache_hit: bool
    terminated_reason: Termination | None
    attempted_turns: Count
    verifier_rejected_once: bool | None
    hallucination_rejected: bool
    status: Literal[
        "HIGH_CONFIDENCE",
        "FALSE_POSITIVE",
        "NEEDS_REVIEW_UNVERIFIED",
        "BUDGET_SKIPPED",
        "LLM_ERROR",
    ]
    verification_status: Literal["PASSED", "FAILED", "NOT_APPLICABLE"]
    llm_ms: Count
    readonly_ms: Count
    verifier_ms: Count


class Locator(_Record):
    session_id: Count
    locator_id: Count
    terminated_reason: Termination | None
    failure_class: Failure | None
    attempted_turns: Count
    requests: Count
    total_tokens: Count
    usage_status: UsageSource
    elapsed_ms: Count
    degraded: bool
    used_fallback_or_mixed: bool


class Observation(_Record):
    session_id: Count
    locator_id: Count | None
    turn: Count
    ordinal: Count
    tool_name: Literal[
        "read_file_lines",
        "read_symbol_definition",
        "find_references",
        "list_repo_files",
        "search_code",
        "locate_code_context",
    ]
    status_code: Literal[
        "OK",
        "TRUNCATED",
        "BATCH_LIMIT_SKIPPED",
        "TURN_OUTPUT_BUDGET_EXCEEDED",
        "DUPLICATE_SUPPRESSED",
        "LOCATOR_UNAVAILABLE",
        "INVALID_ARGUMENT",
        "INVALID_PATH",
        "DENIED_POLICY",
        "NOT_FOUND",
        "TIMEOUT",
        "AST_LIMIT_EXCEEDED",
        "EXCEEDS_SIZE_LIMIT",
        "SCAN_BUDGET_EXCEEDED",
        "BINARY_FILE_REJECTED",
    ]
    truncated: bool
    reasons: list[Reason]
    delivered_chars: Annotated[int, Field(ge=0, le=4000)]
    elapsed_ms: Count

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (
            self.truncated != bool(self.reasons)
            or len(self.reasons) != len(set(self.reasons))
            or (self.truncated and self.status_code == "OK")
        ):
            raise ValueError("Inconsistent truncation")
        return self


class Request(_Record):
    session_id: Count | None
    locator_id: Count | None
    call_id: Count
    tier: Literal["fast", "strong"]
    retry_index: Count
    fallback_index: Count
    max_output_tokens: PositiveInt
    finish_reason: (
        Literal["stop", "length", "tool_calls", "content_filter", "function_call", "other"] | None
    )
    failure_class: Failure | None
    prompt_tokens: Count
    total_tokens: Count
    usage_status: Literal["actual", "estimated"]
    cached_tokens: Count | None

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.cached_tokens is not None and (
            self.usage_status != "actual"
            or not self.cached_tokens <= self.prompt_tokens <= self.total_tokens
        ):
            raise ValueError("Invalid provider cache usage")
        if self.locator_id is not None and self.session_id is None:
            raise ValueError("Missing parent")
        return self


class CacheEvent(_Record):
    session_id: Count | None
    stage: Literal["PRE_FILTER", "CRITIC", "OTHER"]
    event: Literal["MISS", "HIT", "STORED", "EXCLUDED", "READ_INVALID", "WRITE_INVALID"]
    error_class: Literal["tuple_type", "invalid_json", "schema"] | None

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (self.error_class is not None) != self.event.endswith("_INVALID"):
            raise ValueError("Inconsistent cache event")
        return self


class ComparisonProvenance(_Record):
    baseline: Literal[
        "pure_yasa_default",
        "single_pass_llm",
        "yasa_agent_round_0",
        "yasa_agent_round_n",
        "yasa_single_shot",
        "yasa_agent_locator",
    ]
    workload_hash: Digest | None
    config_hash: Digest | None
    routes_hash: Digest | None
    layout: Literal["legacy", "stable"]
    reuse: bool
    notes: bool
    cache_state: Literal["cold", "warm", "unknown"]
    usage_status: UsageSource
    requests: Count
    retries: Count
    result_hits: Count
    result_misses: Count
    physical_reads: Count
    bytes_read: Count
    read_hits: Count
    observation_hits: Count
    known_cache_requests: Count
    cached_tokens: Count | None

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (self.cached_tokens is None) != (self.known_cache_requests == 0) or max(
            self.retries, self.known_cache_requests
        ) > self.requests:
            raise ValueError("Inconsistent request counts")
        return self


_GROUPS = {
    "sessions": Session,
    "locators": Locator,
    "observations": Observation,
    "requests": Request,
    "cache_events": CacheEvent,
    "comparisons": ComparisonProvenance,
}


class RuntimeDiagnostics(_Record):
    schema_version: Literal["1.0"]
    run_id: Id
    kind: Literal["audit", "eval"]
    sampled_ms: Count
    stage_sum_ms: Count | None
    unattributed_ms: Count | None
    dropped_records: Count
    sessions: list[Session]
    locators: list[Locator]
    observations: list[Observation]
    requests: list[Request]
    cache_events: list[CacheEvent]
    comparisons: list[ComparisonProvenance]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.kind == "audit":
            if (
                self.comparisons
                or self.stage_sum_ms is None
                or self.unattributed_ms != self.sampled_ms - self.stage_sum_ms
            ):
                raise ValueError("Inconsistent audit timings")
        elif self.stage_sum_ms is not None or self.unattributed_ms is not None:
            raise ValueError("Unexpected eval timings")
        if sum(len(getattr(self, key)) for key in _GROUPS) > MAX_RECORDS:
            raise ValueError("Too many records")
        sessions = {s.session_id for s in self.sessions}
        locators = {row.locator_id: row.session_id for row in self.locators}
        if len(sessions) != len(self.sessions) or len(locators) != len(self.locators):
            raise ValueError("Duplicate identifier")
        for row in (*self.locators, *self.observations, *self.requests, *self.cache_events):
            if (
                not self.dropped_records
                and row.session_id is not None
                and row.session_id not in sessions
            ):
                raise ValueError("Unknown session")
            if isinstance(row, (Observation, Request)) and row.locator_id is not None:
                if row.locator_id not in locators and self.dropped_records:
                    continue
                if locators.get(row.locator_id) != row.session_id:
                    raise ValueError("Invalid locator")
        return self


def serialize_diagnostics(
    data: RuntimeDiagnostics, run_id: str, kind: str, extra_secrets: Sequence[str] = ()
) -> str:
    redactor = Redactor((), extra_secrets=extra_secrets)

    def literal(annotation: object) -> bool:
        return get_origin(annotation) is Literal or any(
            literal(arg) for arg in get_args(annotation)
        )

    def clean(value: object) -> object:
        if isinstance(value, BaseModel):
            return {
                k: getattr(value, k) if literal(field.annotation) else clean(getattr(value, k))
                for k, field in type(value).model_fields.items()
            }
        if isinstance(value, list):
            return [clean(item) for item in value]
        return redactor.text(value) if isinstance(value, str) else value

    try:
        checked = RuntimeDiagnostics.model_validate(clean(data), strict=True)
        text = checked.model_dump_json()
        if (
            (checked.run_id, checked.kind) != (run_id, kind)
            or len(text.encode()) > MAX_BYTES
            or contains_unredacted_credential(text, extra_secrets)
        ):
            raise ValueError
        return text
    except (ValueError, RedactionError):
        raise ValueError("Unsafe runtime diagnostics") from None


def read_runtime_diagnostics(path: Path) -> RuntimeDiagnostics:
    try:
        if any(p.is_symlink() for p in path.parents):
            raise ValueError
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES or st.st_nlink != 1:
                raise ValueError
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or contains_unredacted_credential(raw.decode()):
            raise ValueError
        data = RuntimeDiagnostics.model_validate_json(raw, strict=True)
        if data.run_id != path.parent.name:
            raise ValueError
        return data
    except (OSError, ValueError):
        raise ValueError("Invalid runtime diagnostics") from None


class DiagnosticsCollector:
    """Keep only bounded, typed records. Aggregate counters live outside this buffer."""

    def __init__(self, kind: Literal["audit", "eval"]):
        self.kind = kind
        self.records = {key: [] for key in _GROUPS}
        self.order: list[str] = []
        self.dropped = 0
        self.ids = {name: count(1) for name in ("session", "locator", "call")}
        self.size = (
            len(self.build("0" * 16, 0, 0 if kind == "audit" else None).model_dump_json().encode())
            + 128
        )

    def add(self, group: str, **values: object) -> None:
        if len(self.order) >= MAX_RECORDS and group != "comparisons":
            self.dropped += 1
            return
        row = _GROUPS[group].model_validate(values)
        size = len(row.model_dump_json().encode()) + bool(self.records[group])
        while len(self.order) >= MAX_RECORDS or self.size + size > MAX_BYTES:
            # Preserve baseline aggregates even when an earlier session filled the detail buffer.
            if group != "comparisons" or len(self.records[group]) == len(self.order):
                self.dropped += 1
                return
            index = next(
                i for i in reversed(range(len(self.order))) if self.order[i] != "comparisons"
            )
            self._drop(index)
        self.size += size
        self.records[group].append(row)
        self.order.append(group)

    def _drop(self, index: int) -> None:
        rows = self.records[self.order.pop(index)]
        self.size -= len(rows.pop().model_dump_json().encode()) + bool(rows)
        self.dropped += 1

    def build(self, run_id: str, sampled_ms: int, stage_sum_ms: int | None) -> RuntimeDiagnostics:
        while True:
            result = RuntimeDiagnostics(
                schema_version="1.0",
                run_id=run_id,
                kind=self.kind,
                sampled_ms=sampled_ms,
                stage_sum_ms=stage_sum_ms,
                unattributed_ms=None if stage_sum_ms is None else sampled_ms - stage_sum_ms,
                dropped_records=self.dropped,
                **self.records,
            )
            if len(result.model_dump_json().encode()) <= MAX_BYTES:
                return result
            self._drop(-1)


_active: ContextVar[DiagnosticsCollector | None] = ContextVar("diagnostics", default=None)
_session: ContextVar[int | None] = ContextVar("session", default=None)
_locator: ContextVar[int | None] = ContextVar("locator", default=None)


@contextmanager
def capture(collector: DiagnosticsCollector | None) -> Iterator[None]:
    token = _active.set(collector)
    try:
        yield
    finally:
        _active.reset(token)


def next_id(name: str) -> int:
    active = _active.get()
    return next(active.ids[name]) if active else 0


@contextmanager
def scope(name: Literal["session", "locator"]) -> Iterator[None]:
    var = _session if name == "session" else _locator
    token = var.set(next_id(name))
    try:
        yield
    finally:
        var.reset(token)


def emit(group: str, **values: object) -> None:
    active = _active.get()
    if active is None:
        return
    if group != "comparisons":
        values["session_id"] = _session.get()
        if group in ("observations", "locators", "sessions") and _session.get() is None:
            return
    if group in ("observations", "locators", "requests"):
        values["locator_id"] = _locator.get() if _session.get() is not None else None
    active.add(group, **values)


def enabled() -> bool:
    return _active.get() is not None
