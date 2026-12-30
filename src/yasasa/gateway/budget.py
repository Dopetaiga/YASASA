"""One shared ledger per run, including failed requests, retries, and tool turns."""

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from threading import Lock
from typing import Any, Literal

from .errors import BudgetExceededError

type Tier = Literal["fast", "strong"]
type UsageStatus = Literal["actual", "mixed", "estimated", "none"]
type SettlementListener = Callable[[Tier, int, "Usage"], None]


def estimate_messages_tokens(
    messages: Sequence[Mapping[str, Any]],
    tools: Sequence[Mapping[str, Any]] | None = None,
) -> int:
    """Estimate prompt tokens across full messages (including None content/tool_calls) and tools."""
    total_chars = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total_chars += len(content)
        elif content is not None:
            total_chars += len(
                json.dumps(content, ensure_ascii=False, separators=(",", ":"), default=str)
            )
        tool_calls = msg.get("tool_calls")
        if tool_calls:
            total_chars += len(
                json.dumps(tool_calls, ensure_ascii=False, separators=(",", ":"), default=str)
            )
        if msg.get("role") == "tool" and msg.get("tool_call_id"):
            total_chars += len(str(msg["tool_call_id"]))
    if tools:
        total_chars += len(json.dumps(list(tools), ensure_ascii=False, separators=(",", ":")))
    return max(1, (total_chars + 3) // 4)


@dataclass(frozen=True)
class Usage:
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    estimated: bool
    is_retry: bool = False
    cached_tokens: int | None = None

    @classmethod
    def from_response(
        cls,
        usage: object,
        prompt_tokens: int,
        completion: object,
    ) -> "Usage":
        if isinstance(usage, dict):
            total = usage.get("total_tokens")
            if type(total) is int and total >= 0:
                prompt = usage.get("prompt_tokens")
                details = usage.get("prompt_tokens_details")
                cached = details.get("cached_tokens") if isinstance(details, dict) else None
                if not (
                    type(cached) is int and type(prompt) is int and 0 <= cached <= prompt <= total
                ):
                    cached = None
                output = usage.get("completion_tokens")
                if type(prompt) is not int or not 0 <= prompt <= total:
                    prompt = total - output if type(output) is int and 0 <= output <= total else 0
                if type(output) is not int or not 0 <= output <= total:
                    output = total - prompt
                return cls(prompt, output, total, False, cached_tokens=cached)
        if isinstance(completion, str):
            comp_len = len(completion)
        elif completion is None:
            comp_len = 0
        else:
            try:
                comp_len = len(
                    json.dumps(completion, ensure_ascii=False, separators=(",", ":"), default=str)
                )
            except Exception:  # noqa: BLE001
                comp_len = len(str(completion))
        output = (comp_len + 3) // 4
        return cls(prompt_tokens, output, max(1, prompt_tokens + output), True)


class BudgetTracker:
    def __init__(self, max_llm_calls: int, max_total_tokens: int):
        if min(max_llm_calls, max_total_tokens) < 0:
            raise ValueError("Budget limits cannot be negative")
        self.max_llm_calls = max_llm_calls
        self.max_total_tokens = max_total_tokens
        self.llm_calls_used = 0
        self.settled_tokens = 0
        self.in_flight_reserved = 0
        self.tokens_by_tier: dict[str, int] = {}
        self.budget_tripped = False
        self.overrun_warning_count = 0
        self.overrun_warnings: list[str] = []
        self._actual = self._estimated = False
        self._listeners: list[SettlementListener] = []
        self._lock = Lock()

    def add_settlement_listener(self, listener: SettlementListener) -> None:
        with self._lock:
            self._listeners.append(listener)

    def remove_settlement_listener(self, listener: SettlementListener) -> None:
        """Idempotently unregister a settlement listener under lock."""
        with self._lock:
            try:
                self._listeners.remove(listener)
            except ValueError:
                pass

    def reserve(self, estimated_prompt_tokens: int, max_output_tokens: int) -> int:
        if estimated_prompt_tokens < 0 or max_output_tokens <= 0:
            raise ValueError("Invalid token estimate or output limit")
        amount = estimated_prompt_tokens + max_output_tokens
        with self._lock:
            if (
                self.budget_tripped
                or self.llm_calls_used >= self.max_llm_calls
                or self.settled_tokens + self.in_flight_reserved + amount > self.max_total_tokens
            ):
                self.budget_tripped = True
                raise BudgetExceededError("Request would exceed the run budget")
            self.in_flight_reserved += amount
            self.llm_calls_used += 1
            return amount

    def settle(self, tier: Tier, reserved: int, usage: Usage) -> None:
        with self._lock:
            self.in_flight_reserved -= reserved
            self.settled_tokens += usage.total_tokens
            self.tokens_by_tier[tier] = self.tokens_by_tier.get(tier, 0) + usage.total_tokens
            self._estimated |= usage.estimated
            self._actual |= not usage.estimated
            if usage.total_tokens > reserved:
                self.overrun_warning_count += 1
                self.overrun_warnings.append(
                    f"Settled usage ({usage.total_tokens}) exceeded reservation ({reserved}) "
                    f"on tier '{tier}'; total settled={self.settled_tokens}/{self.max_total_tokens}"
                )
            # Only trip run-level budget when cumulative settled tokens strictly exceed the limit.
            # When settled_tokens == max_total_tokens, the current completed work stays COMPLETED,
            # while any subsequent reserve() call will immediately exceed max_total_tokens and trip.
            if self.settled_tokens > self.max_total_tokens:
                self.budget_tripped = True
            listeners = tuple(self._listeners)
        for listener in listeners:
            listener(tier, reserved, usage)

    @property
    def usage_status(self) -> UsageStatus:
        if self._estimated:
            return "mixed" if self._actual else "estimated"
        return "actual" if self._actual else "none"

    def telemetry_fields(self) -> dict[str, object]:
        with self._lock:
            return {
                "llm_calls_used": self.llm_calls_used,
                "llm_calls_limit": self.max_llm_calls,
                "tokens_by_tier": self.tokens_by_tier.copy(),
                "usage_status": self.usage_status,
                "budget_tripped": self.budget_tripped,
            }
