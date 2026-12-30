"""Generic runtime types for BoundedAgentLoop, decoupled from frozen report schemas."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel

from ..gateway.budget import Tier, Usage

TerminatedReason = Literal[
    "SUBMITTED",
    "MAX_STEPS_EXCEEDED",
    "VERIFIER_FAILED",
    "BUDGET_EXCEEDED",
    "PROTOCOL_ERROR",
    "GATEWAY_ERROR",
]


@dataclass(frozen=True, slots=True)
class AgentTraceStep:
    """Internal metadata-only trace step decoupled from frozen AuditReport ToolTraceStep."""

    step_index: int
    tool_name: str
    ok: bool
    status_code: str
    target_path: str | None = None
    line_range: tuple[int, int] | str | None = None
    symbol: str | None = None
    item_count: int = 0
    truncated: bool = False
    duplicate_suppressed: bool = False
    elapsed_ms: int = 0
    reasons: tuple[str, ...] = ()
    delivered_chars: int = 0


@dataclass(frozen=True, slots=True)
class AgentToolObservation:
    """Serialized redacted observation returned by a readonly tool handler."""

    observation_json: str
    trace_step: AgentTraceStep


@dataclass(frozen=True, slots=True)
class VerifierResult[V]:
    """Deterministic post-submission verification outcome."""

    passed: bool
    data: V | None = None
    failures: tuple[str, ...] = ()
    item_count: int = 0
    failure_status_code: str = "VERIFIER_FAILED"
    repair_instruction: str = (
        "Fix the validation failures using only verified data observed via tools and resubmit."
    )


ReadonlyToolHandler = Callable[
    [int, str, str, dict[str, Any]],
    AgentToolObservation,
]


@dataclass(frozen=True, slots=True)
class AgentLoopConfig[T: BaseModel]:
    """Immutable configuration for one BoundedAgentLoop run."""

    tier: Tier
    max_steps: int
    readonly_tool_names: frozenset[str]
    terminal_tool_name: str
    terminal_schema: type[T]
    tools_all: tuple[dict[str, Any], ...]
    tools_terminal_only: tuple[dict[str, Any], ...]
    temperature: float = 0.0
    max_output_tokens: int | None = None
    final_step_tool_choice: Any | None = None
    final_step_prompt_hint: str | None = None
    non_tool_prompt_hint: str | None = None
    max_verifier_repairs: int = 1
    max_readonly_calls_per_turn: int = 8
    required_trust_domain: tuple[str, str, int] | None = None
    untracked_diagnostic_tools: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class AgentLoopOutcome[T: BaseModel]:
    """Complete structured outcome returned by BoundedAgentLoop.run()."""

    payload: T | None
    last_payload: T | None
    terminated_reason: TerminatedReason
    trace: list[AgentTraceStep] = field(default_factory=list)
    verifier_rejected_once: bool = False
    verifier_data: Any = None
    verifier_failures: list[str] = field(default_factory=list)
    pinned_endpoint_index: int | None = None
    trust_domain: tuple[str, str, int] | None = None
    model_used: str | None = None
    mixed_model: bool = False
    usage: Usage = field(default_factory=lambda: Usage(0, 0, 0, False))
    attempted_turns: int = 0
    llm_ns: int = 0
    readonly_ns: int = 0
    verifier_ns: int = 0
    error_reason: str | None = None
    failure_class: str | None = None

    @property
    def llm_ms(self) -> int:
        return self.llm_ns // 1_000_000

    @property
    def verifier_ms(self) -> int:
        return self.verifier_ns // 1_000_000

    @property
    def readonly_ms(self) -> int:
        return self.readonly_ns // 1_000_000
