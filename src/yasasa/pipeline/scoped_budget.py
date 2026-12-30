"""Dual-dimension scoped sub-budget controller layered over BudgetTracker."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import Lock
from typing import TYPE_CHECKING

from ..caseboard.schemas import MAX_ACTIVE_INVESTIGATIONS, BudgetProfile
from ..gateway.budget import BudgetTracker, Tier, Usage
from ..gateway.errors import BudgetExceededError

if TYPE_CHECKING:
    from ..gateway.client import TieredModelGateway


class ScopedBudgetExceededError(BudgetExceededError):
    """Local stage or single-hypothesis cap exceeded; NEVER trips global BudgetTracker."""


@dataclass(frozen=True, slots=True)
class StageQuota:
    """Allocated token and call limits for a single stage or hypothesis."""

    name: str
    max_tokens: int
    max_calls: int


@dataclass(frozen=True, slots=True)
class QuotaAllocation:
    """Linked Quota A (no falsifier) / Quota B (--enable-falsifier) schedule."""

    profile: BudgetProfile
    total_tokens: int
    total_calls: int
    map_quota: StageQuota
    hypothesize_quota: StageQuota
    investigate_total_quota: StageQuota
    per_hypothesis_quota: StageQuota
    falsifier_quota: StageQuota
    max_investigations: int = MAX_ACTIVE_INVESTIGATIONS

    @classmethod
    def compute(
        cls,
        *,
        total_tokens: int,
        total_calls: int,
        enable_falsifier: bool,
        max_investigations: int = MAX_ACTIVE_INVESTIGATIONS,
    ) -> QuotaAllocation:
        """Compute proportional dual-dimension allocations respecting all invariants.

        Quota A (enable_falsifier=False):
            MAP 10% | HYPOTHESIZE 10% | INVESTIGATE 80% (8 x 10% = 80%) | FALSIFIER 0%
        Quota B (enable_falsifier=True):
            MAP 10% | HYPOTHESIZE 10% | INVESTIGATE 65% (8 x 8% = 64% <= 65%) | FALSIFIER 15%
        """
        if total_tokens < 0 or total_calls < 0:
            raise ValueError("Budget limits cannot be negative")
        if max_investigations < 1:
            raise ValueError("max_investigations must be >= 1")

        profile: BudgetProfile = "quota_b" if enable_falsifier else "quota_a"
        inv_pct = 65 if enable_falsifier else 80
        per_hyp_pct = 8 if enable_falsifier else 10
        fal_pct = 15 if enable_falsifier else 0

        map_tokens = (total_tokens * 10) // 100
        hyp_tokens = (total_tokens * 10) // 100
        inv_tokens = (total_tokens * inv_pct) // 100
        per_hyp_tokens = (total_tokens * per_hyp_pct) // 100
        fal_tokens = (total_tokens * fal_pct) // 100

        # Ensure per_hypothesis * max_investigations <= investigate_total
        if per_hyp_tokens * max_investigations > inv_tokens:
            per_hyp_tokens = inv_tokens // max_investigations

        # Call allocations floored proportionally with documented minimums when budget permits.
        # Note: for tiny total_calls (< 20 under Quota A or < 25 under Quota B), minimum-1 stage
        # floors apply to MAP/HYPOTHESIZE/FALSIFIER before INVESTIGATE receives the remainder.
        map_calls = (total_calls * 10) // 100
        hyp_calls = (total_calls * 10) // 100
        inv_calls = (total_calls * inv_pct) // 100
        fal_calls = (total_calls * fal_pct) // 100

        if total_calls >= 1 and map_calls < 1:
            map_calls = 1
        if total_calls >= 2 and hyp_calls < 1:
            hyp_calls = 1
        if enable_falsifier and total_calls >= 3 and fal_calls < 1:
            fal_calls = 1

        remaining_for_inv = max(0, total_calls - map_calls - hyp_calls - fal_calls)
        inv_calls = min(inv_calls, remaining_for_inv) if inv_calls > 0 else remaining_for_inv

        per_hyp_calls = (total_calls * per_hyp_pct) // 100
        if total_calls >= 4 and per_hyp_calls < 2:
            per_hyp_calls = min(2, inv_calls) if inv_calls > 0 else 0
        if inv_calls >= max_investigations:
            per_hyp_calls = min(per_hyp_calls, max(1, inv_calls // max_investigations))
        elif max_investigations > 0 and per_hyp_calls > inv_calls:
            per_hyp_calls = inv_calls

        return cls(
            profile=profile,
            total_tokens=total_tokens,
            total_calls=total_calls,
            map_quota=StageQuota("MAP", map_tokens, map_calls),
            hypothesize_quota=StageQuota("HYPOTHESIZE", hyp_tokens, hyp_calls),
            investigate_total_quota=StageQuota("INVESTIGATE", inv_tokens, inv_calls),
            per_hypothesis_quota=StageQuota("HYPOTHESIS", per_hyp_tokens, per_hyp_calls),
            falsifier_quota=StageQuota("FALSIFIER", fal_tokens, fal_calls),
            max_investigations=max_investigations,
        )


_ACTIVE_SCOPES: ContextVar[tuple[ScopedBudgetView, ...]] = ContextVar(
    "yasasa_active_budget_scopes", default=()
)


class _ScopedBudgetProxy:
    """Thin proxy swapped onto gateway.budget during a scope so reserve() enforces sub-caps.

    Single ownership of settlement accounting: settle() delegates to the underlying
    BudgetTracker, which fires the listener registered via add_settlement_listener().
    """

    def __init__(self, tracker: BudgetTracker, scopes: tuple[ScopedBudgetView, ...]) -> None:
        self._tracker = tracker
        self._scopes = scopes

    @property
    def max_llm_calls(self) -> int:
        return self._tracker.max_llm_calls

    @property
    def max_total_tokens(self) -> int:
        return self._tracker.max_total_tokens

    @property
    def llm_calls_used(self) -> int:
        return self._tracker.llm_calls_used

    @property
    def settled_tokens(self) -> int:
        return self._tracker.settled_tokens

    @property
    def in_flight_reserved(self) -> int:
        return self._tracker.in_flight_reserved

    @property
    def tokens_by_tier(self) -> dict[str, int]:
        return self._tracker.tokens_by_tier

    @property
    def budget_tripped(self) -> bool:
        return self._tracker.budget_tripped

    @property
    def usage_status(self) -> str:
        return self._tracker.usage_status

    def add_settlement_listener(self, listener: object) -> None:
        self._tracker.add_settlement_listener(listener)  # type: ignore[arg-type]

    def remove_settlement_listener(self, listener: object) -> None:
        self._tracker.remove_settlement_listener(listener)  # type: ignore[arg-type]

    def telemetry_fields(self) -> dict[str, object]:
        return self._tracker.telemetry_fields()

    def reserve(self, estimated_prompt_tokens: int, max_output_tokens: int) -> int:
        if estimated_prompt_tokens < 0 or max_output_tokens <= 0:
            raise ValueError("Invalid token estimate or output limit")
        amount = estimated_prompt_tokens + max_output_tokens

        # Check every active nested scope BEFORE reserving on the global tracker
        for scope in self._scopes:
            scope.check_reserve(amount)

        # Track in-flight reservations locally across active scopes
        acquired: list[ScopedBudgetView] = []
        try:
            for scope in self._scopes:
                scope._begin_flight(amount)
                acquired.append(scope)
            return self._tracker.reserve(estimated_prompt_tokens, max_output_tokens)
        except Exception:
            for scope in reversed(acquired):
                scope._abort_flight(amount)
            raise

    def settle(self, tier: Tier, reserved: int, usage: Usage) -> None:
        # Real tracker.settle() fires the settlement listeners which record tokens/calls
        # and release in-flight reservations in one place (no double-counting).
        try:
            self._tracker.settle(tier, reserved, usage)
        finally:
            for scope in self._scopes:
                scope._ensure_flight_released(reserved)


class ScopedBudgetView:
    """Thread/context-safe dual-dimension sub-budget layered via add_settlement_listener()."""

    def __init__(
        self,
        tracker: BudgetTracker,
        *,
        name: str,
        max_tokens: int,
        max_calls: int,
        register_listener: bool = True,
    ) -> None:
        if max_tokens < 0 or max_calls < 0:
            raise ValueError("Scoped budget limits cannot be negative")
        self._tracker = tracker
        self.name = name
        self.max_tokens = max_tokens
        self.max_calls = max_calls

        self._lock = Lock()
        self.tokens_used: int = 0
        self.calls_used: int = 0
        self._in_flight_tokens: int = 0
        self._in_flight_calls: int = 0
        self._pending_reserves: list[int] = []
        self.scope_tripped: bool = False
        self.trip_reason: str | None = None

        self._listener_enabled = register_listener
        self._listener_registered = False
        self._active_depth = 0

    def _acquire_listener(self) -> None:
        if not self._listener_enabled:
            return
        with self._lock:
            self._active_depth += 1
            if not self._listener_registered:
                self._tracker.add_settlement_listener(self._on_settlement)
                self._listener_registered = True

    def _release_listener(self) -> None:
        if not self._listener_enabled:
            return
        with self._lock:
            if self._active_depth > 0:
                self._active_depth -= 1
            if self._active_depth == 0 and self._listener_registered:
                self._tracker.remove_settlement_listener(self._on_settlement)
                self._listener_registered = False

    def _on_settlement(self, _tier: Tier, reserved: int, usage: Usage) -> None:
        # Credit only while this scope is active in the current ContextVar chain.
        if self not in _ACTIVE_SCOPES.get():
            return
        with self._lock:
            if reserved in self._pending_reserves:
                self._pending_reserves.remove(reserved)
                self._in_flight_tokens = max(0, self._in_flight_tokens - reserved)
                self._in_flight_calls = max(0, self._in_flight_calls - 1)
            self.tokens_used += usage.total_tokens
            self.calls_used += 1
            if self.tokens_used > self.max_tokens:
                self.scope_tripped = True
                self.trip_reason = (
                    f"Scoped token cap exceeded for '{self.name}' "
                    f"({self.tokens_used}/{self.max_tokens})"
                )
            elif self.calls_used > self.max_calls:
                self.scope_tripped = True
                self.trip_reason = (
                    f"Scoped call cap exceeded for '{self.name}' "
                    f"({self.calls_used}/{self.max_calls})"
                )

    def _begin_flight(self, reserved: int) -> None:
        with self._lock:
            self._pending_reserves.append(reserved)
            self._in_flight_tokens += reserved
            self._in_flight_calls += 1

    def _abort_flight(self, reserved: int) -> None:
        with self._lock:
            if reserved in self._pending_reserves:
                self._pending_reserves.remove(reserved)
                self._in_flight_tokens = max(0, self._in_flight_tokens - reserved)
                self._in_flight_calls = max(0, self._in_flight_calls - 1)

    def _ensure_flight_released(self, reserved: int) -> None:
        with self._lock:
            if reserved in self._pending_reserves:
                self._pending_reserves.remove(reserved)
                self._in_flight_tokens = max(0, self._in_flight_tokens - reserved)
                self._in_flight_calls = max(0, self._in_flight_calls - 1)

    @property
    def remaining_tokens(self) -> int:
        with self._lock:
            return max(0, self.max_tokens - self.tokens_used - self._in_flight_tokens)

    @property
    def remaining_calls(self) -> int:
        with self._lock:
            return max(0, self.max_calls - self.calls_used - self._in_flight_calls)

    @property
    def global_remaining_tokens(self) -> int:
        return max(
            0,
            self._tracker.max_total_tokens
            - self._tracker.settled_tokens
            - self._tracker.in_flight_reserved,
        )

    @property
    def global_remaining_calls(self) -> int:
        return max(0, self._tracker.max_llm_calls - self._tracker.llm_calls_used)

    def check_reserve(self, amount: int) -> None:
        """Raise ScopedBudgetExceededError locally without ever setting global budget_tripped."""
        with self._lock:
            if self.calls_used + self._in_flight_calls + 1 > self.max_calls:
                self.scope_tripped = True
                self.trip_reason = (
                    f"SCOPED_CALL_CAP_EXCEEDED: '{self.name}' "
                    f"({self.calls_used + self._in_flight_calls + 1}>{self.max_calls})"
                )
                raise ScopedBudgetExceededError(self.trip_reason)
            if self.tokens_used + self._in_flight_tokens + amount > self.max_tokens:
                self.scope_tripped = True
                self.trip_reason = (
                    f"SCOPED_TOKEN_CAP_EXCEEDED: '{self.name}' "
                    f"({self.tokens_used + self._in_flight_tokens + amount}>{self.max_tokens})"
                )
                raise ScopedBudgetExceededError(self.trip_reason)

    def can_start_work(
        self,
        *,
        min_tokens: int = 1,
        min_calls: int = 1,
        reserve_global_tokens: int = 0,
        reserve_global_calls: int = 0,
    ) -> bool:
        """Check whether both this scope and the global tracker can start another unit."""
        if self._tracker.budget_tripped:
            return False
        if self.remaining_tokens < min_tokens or self.remaining_calls < min_calls:
            return False
        if self.global_remaining_tokens - reserve_global_tokens < min_tokens:
            return False
        if self.global_remaining_calls - reserve_global_calls < min_calls:
            return False
        return True

    @contextmanager
    def activate(self) -> Iterator[ScopedBudgetView]:
        """Mark this scope active for BudgetTracker settlement listener attribution."""
        self._acquire_listener()
        current = _ACTIVE_SCOPES.get()
        token = _ACTIVE_SCOPES.set((*current, self))
        try:
            yield self
        finally:
            _ACTIVE_SCOPES.reset(token)
            self._release_listener()

    @contextmanager
    def bind_gateway(self, gateway: TieredModelGateway) -> Iterator[ScopedBudgetView]:
        """Temporarily wrap gateway.budget to enforce this scope (and any parent scopes)."""
        self._acquire_listener()
        prev_budget = gateway.budget
        current = _ACTIVE_SCOPES.get()
        new_stack = (*current, self)
        token = _ACTIVE_SCOPES.set(new_stack)
        gateway.budget = _ScopedBudgetProxy(self._tracker, new_stack)  # type: ignore[assignment]
        try:
            yield self
        finally:
            gateway.budget = prev_budget
            _ACTIVE_SCOPES.reset(token)
            self._release_listener()
