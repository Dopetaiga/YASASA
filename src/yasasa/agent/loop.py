"""Immutable generic bounded multi-step tool-calling agent loop."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from pydantic import BaseModel, ValidationError

from ..gateway import (
    BudgetExceededError,
    ModelGatewayError,
    TieredModelGateway,
    strip_markdown_fences,
)
from ..gateway.budget import Usage
from ..gateway.client import failure_class
from ..runtime_diagnostics import emit
from ..security import RedactionError, redact_log_text
from .types import (
    AgentLoopConfig,
    AgentLoopOutcome,
    AgentTraceStep,
    ReadonlyToolHandler,
    TerminatedReason,
    VerifierResult,
)

AGENT_LOOP_VERSION = "loop_v3"
MAX_READONLY_CALLS_PER_TURN = 8
MAX_RAW_TOOL_CALLS_PER_TURN = 32
MAX_TURN_OBSERVATION_CHARS = 16_000
_MIN_TURN_OBSERVATION_RESERVE = 200


class LoopProtocolError(ValueError):
    """Raised when a model turn violates bounded tool-calling protocol."""


class InvalidToolArgumentsError(LoopProtocolError):
    """Raised when an authorized tool call has malformed or non-object JSON arguments."""

    def __init__(self, message: str, *, tool_name: str) -> None:
        super().__init__(message)
        self.tool_name = tool_name


def _canonical_args_key(tool_name: str, arguments: Mapping[str, Any]) -> str:
    return json.dumps(
        [tool_name, arguments],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def validate_turn_tool_calls(
    raw_calls: Sequence[Mapping[str, Any]],
    *,
    readonly_tool_names: frozenset[str],
    terminal_tool_name: str,
    allow_readonly: bool,
) -> list[tuple[str, str, dict[str, Any]]]:
    """Validate one model turn's tool_calls structurally against active tool permissions."""
    if not raw_calls:
        raise LoopProtocolError("Empty tool_calls list")
    if len(raw_calls) > MAX_RAW_TOOL_CALLS_PER_TURN:
        raise LoopProtocolError(
            f"Too many raw tool calls in one turn: {len(raw_calls)} > {MAX_RAW_TOOL_CALLS_PER_TURN}"
        )

    seen_ids: set[str] = set()
    parsed: list[tuple[str, str, dict[str, Any]]] = []
    has_terminal = False
    has_readonly = False
    first_arg_error: InvalidToolArgumentsError | None = None

    for item in raw_calls:
        call_id = item.get("id")
        if not isinstance(call_id, str) or not call_id.strip():
            raise LoopProtocolError("Missing or invalid tool_call id")
        if call_id in seen_ids:
            raise LoopProtocolError(f"Duplicate tool_call_id in single turn: {call_id}")
        seen_ids.add(call_id)

        fn = item.get("function")
        if not isinstance(fn, Mapping):
            raise LoopProtocolError(f"Tool call {call_id} missing function object")
        name = fn.get("name")
        if not isinstance(name, str):
            raise LoopProtocolError(f"Tool call {call_id} missing function name")

        if name == terminal_tool_name:
            has_terminal = True
        elif name in readonly_tool_names:
            if not allow_readonly:
                raise LoopProtocolError(
                    f"Read-only tool '{name}' is forbidden on terminal-only step"
                )
            has_readonly = True
        else:
            raise LoopProtocolError(f"Unknown or unauthorized tool name: {name}")

        raw_args = fn.get("arguments", "{}")
        if isinstance(raw_args, Mapping):
            args_dict = dict(raw_args)
        elif isinstance(raw_args, str):
            try:
                decoded = json.loads(raw_args)
            except ValueError:
                if first_arg_error is None:
                    first_arg_error = InvalidToolArgumentsError(
                        f"Tool call {call_id} ({name}) arguments are not valid JSON",
                        tool_name=name,
                    )
                continue
            if not isinstance(decoded, dict):
                if first_arg_error is None:
                    first_arg_error = InvalidToolArgumentsError(
                        f"Tool call {call_id} ({name}) arguments must be an object",
                        tool_name=name,
                    )
                continue
            args_dict = decoded
        else:
            if first_arg_error is None:
                first_arg_error = InvalidToolArgumentsError(
                    f"Tool call {call_id} ({name}) has invalid arguments type",
                    tool_name=name,
                )
            continue

        parsed.append((call_id, name, args_dict))

    if has_terminal and has_readonly:
        raise LoopProtocolError(f"Cannot mix {terminal_tool_name} with read-only tools in one turn")
    if has_terminal and len(raw_calls) > 1:
        raise LoopProtocolError(f"At most one {terminal_tool_name} call is allowed per turn")
    if first_arg_error is not None:
        raise first_arg_error

    return parsed


class BoundedAgentLoop[T: BaseModel]:
    """Generic, zero-privilege bounded multi-step tool loop shared across personas."""

    def __init__(
        self,
        gateway: TieredModelGateway,
        config: AgentLoopConfig[T],
    ) -> None:
        if config.max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        if config.max_verifier_repairs < 0:
            raise ValueError("max_verifier_repairs must be >= 0")
        if not 1 <= config.max_readonly_calls_per_turn <= 16:
            raise ValueError("max_readonly_calls_per_turn must be between 1 and 16")
        self.gateway = gateway
        self.config = config
        self.active_trust_domain: tuple[str, str, int] | None = config.required_trust_domain

    def run(
        self,
        *,
        initial_messages: Sequence[Mapping[str, Any]],
        readonly_handler: ReadonlyToolHandler,
        verifier_hook: Callable[[T], VerifierResult[Any]] | None = None,
    ) -> AgentLoopOutcome[T]:
        """Run bounded investigation until terminal submission, budget trip, or step cap."""
        cfg = self.config
        messages: list[dict[str, Any]] = [dict(m) for m in initial_messages]
        trace: list[AgentTraceStep] = []
        seen_readonly_calls: set[str] = set()

        pinned_idx: int | None = None
        active_domain: tuple[str, str, int] | None = cfg.required_trust_domain
        self.active_trust_domain = active_domain
        mixed_model = False
        model_used: str | None = None
        verifier_rejected_once = False
        verifier_repairs_used = 0
        protocol_arg_repairs_used = 0
        last_step_was_verifier_repair = False
        last_payload: T | None = None
        last_verifier_data: Any = None
        last_verifier_failures: list[str] = []

        agg_prompt_tok = 0
        agg_comp_tok = 0
        agg_total_tok = 0
        any_estimated = False
        llm_ns = 0
        verifier_ns = 0

        final_choice = (
            cfg.final_step_tool_choice
            if cfg.final_step_tool_choice is not None
            else {"type": "function", "function": {"name": cfg.terminal_tool_name}}
        )
        non_tool_hint = cfg.non_tool_prompt_hint or (
            f"Please invoke an authorized read-only tool or call `{cfg.terminal_tool_name}` "
            "with a valid schema payload."
        )
        final_step_hint = cfg.final_step_prompt_hint or (
            f"This is the final step. Call `{cfg.terminal_tool_name}` now with a complete, "
            "substantive, schema-valid payload based on observed facts. "
            "Do not output placeholder text."
        )

        attempted_turns = readonly_ns = 0

        def finish(
            reason: TerminatedReason, error: str | None, failure: str | None
        ) -> AgentLoopOutcome[T]:
            return AgentLoopOutcome(
                payload=last_payload if reason == "SUBMITTED" else None,
                last_payload=last_payload,
                terminated_reason=reason,
                trace=trace,
                verifier_rejected_once=verifier_rejected_once,
                verifier_data=last_verifier_data,
                verifier_failures=last_verifier_failures,
                pinned_endpoint_index=pinned_idx,
                trust_domain=active_domain,
                model_used=model_used,
                mixed_model=mixed_model,
                usage=Usage(agg_prompt_tok, agg_comp_tok, agg_total_tok, any_estimated),
                llm_ns=llm_ns,
                verifier_ns=verifier_ns,
                readonly_ns=readonly_ns,
                attempted_turns=attempted_turns,
                error_reason=error,
                failure_class=failure,
            )

        def deliver(step_trace: AgentTraceStep, content: str, call_id: str, ordinal: int) -> int:
            trace.append(replace(step_trace, delivered_chars=len(content)))
            messages.append({"role": "tool", "tool_call_id": call_id, "content": content})
            if step_trace.tool_name not in cfg.untracked_diagnostic_tools:
                emit(
                    "observations",
                    turn=step_trace.step_index,
                    ordinal=ordinal,
                    tool_name=step_trace.tool_name,
                    status_code=step_trace.status_code,
                    truncated=step_trace.truncated,
                    reasons=list(step_trace.reasons),
                    delivered_chars=len(content),
                    elapsed_ms=step_trace.elapsed_ms,
                )
            return len(content)

        for step in range(1, cfg.max_steps + 1):
            was_verifier_repair = last_step_was_verifier_repair
            last_step_was_verifier_repair = False
            is_last_step = step == cfg.max_steps
            active_tools = cfg.tools_terminal_only if is_last_step else cfg.tools_all
            active_choice: Any = final_choice if is_last_step else "auto"

            turn_messages: list[dict[str, Any]] = messages
            if is_last_step and cfg.max_steps > 1 and not was_verifier_repair:
                turn_messages = list(messages)
                if turn_messages and turn_messages[-1].get("role") == "user":
                    prev_user = dict(turn_messages[-1])
                    prev_content = str(prev_user.get("content") or "")
                    prev_user["content"] = (
                        f"{prev_content}\n\n{final_step_hint}" if prev_content else final_step_hint
                    )
                    turn_messages[-1] = prev_user
                else:
                    turn_messages.append({"role": "user", "content": final_step_hint})

            attempted_turns += 1
            t_turn = time.monotonic_ns()
            try:
                turn = self.gateway.call_with_tools(
                    cfg.tier,
                    turn_messages,
                    active_tools,
                    tool_choice=active_choice,
                    max_output_tokens=cfg.max_output_tokens,
                    temperature=cfg.temperature,
                    pinned_endpoint_index=pinned_idx,
                    required_trust_domain=cfg.required_trust_domain,
                )
            except RedactionError:
                # Terminating Fail-Closed error: propagate upward without swallowing or fallback.
                raise
            except BudgetExceededError as exc:
                llm_ns += time.monotonic_ns() - t_turn
                return finish(
                    "BUDGET_EXCEEDED", redact_log_text(str(exc)) or "Budget exceeded", "BUDGET"
                )
            except ModelGatewayError as exc:
                llm_ns += time.monotonic_ns() - t_turn
                return finish(
                    "GATEWAY_ERROR",
                    redact_log_text(f"Agent gateway failed: {exc}"),
                    failure_class(exc.failures[-1][1]) if exc.failures else "OTHER",
                )

            llm_ns += time.monotonic_ns() - t_turn
            if pinned_idx is None:
                pinned_idx = turn.endpoint_index
            if turn.trust_domain is not None:
                active_domain = turn.trust_domain
                self.active_trust_domain = active_domain
            mixed_model = mixed_model or turn.mixed_model
            model_used = turn.model_used
            agg_prompt_tok += turn.usage.prompt_tokens
            agg_comp_tok += turn.usage.completion_tokens
            agg_total_tok += turn.usage.total_tokens
            any_estimated = any_estimated or turn.usage.estimated

            candidate: T | None = None
            submit_call_id: str | None = None

            if not turn.tool_calls:
                # Allow graceful convergence if model returned valid terminal JSON directly.
                raw_text = strip_markdown_fences(turn.content)
                try:
                    parsed = cfg.terminal_schema.model_validate_json(raw_text, strict=True)
                    clean_json = self.gateway.redact_json_text(parsed.model_dump_json())
                    candidate = cfg.terminal_schema.model_validate_json(clean_json, strict=True)
                except RedactionError:
                    raise
                except ValidationError:
                    if not is_last_step:
                        messages.append(
                            {
                                "role": "assistant",
                                "content": self.gateway.redact_text(turn.content)[:500],
                            }
                        )
                        messages.append({"role": "user", "content": non_tool_hint})
                        continue
            else:
                try:
                    validated_calls = validate_turn_tool_calls(
                        turn.tool_calls,
                        readonly_tool_names=cfg.readonly_tool_names,
                        terminal_tool_name=cfg.terminal_tool_name,
                        allow_readonly=not is_last_step,
                    )
                except InvalidToolArgumentsError as exc:
                    trace.append(
                        AgentTraceStep(
                            step_index=step,
                            tool_name=exc.tool_name,
                            ok=False,
                            status_code="INVALID_TOOL_ARGS_JSON",
                            item_count=0,
                            elapsed_ms=0,
                        )
                    )
                    if protocol_arg_repairs_used < 1 and not is_last_step:
                        protocol_arg_repairs_used += 1
                        safe_content = (
                            self.gateway.redact_text(turn.content)[:500].strip()
                            if turn.content
                            else ""
                        )
                        messages.append(
                            {
                                "role": "assistant",
                                "content": safe_content
                                or "[Malformed tool call arguments omitted]",
                            }
                        )
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"Your previous `{exc.tool_name}` tool call had invalid JSON "
                                    "arguments (likely truncated or malformed JSON) and was NOT "
                                    "executed. Re-issue your tool call with a complete, valid JSON "
                                    "object matching the schema. Keep string fields concise so the "
                                    "JSON is not truncated."
                                ),
                            }
                        )
                        continue
                    return finish(
                        "PROTOCOL_ERROR",
                        redact_log_text(f"Tool protocol violation: {exc}"),
                        "PROTOCOL",
                    )
                except LoopProtocolError as exc:
                    return finish(
                        "PROTOCOL_ERROR",
                        redact_log_text(f"Tool protocol violation: {exc}"),
                        "PROTOCOL",
                    )

                messages.append(
                    {
                        "role": "assistant",
                        "content": turn.content or None,
                        "tool_calls": turn.tool_calls,
                    }
                )

                # Readonly investigation turn (with soft batch cap + turn output guard)
                if validated_calls[0][1] != cfg.terminal_tool_name:
                    turn_obs_chars = 0
                    total_in_turn = len(validated_calls)
                    for idx_in_turn, (call_id, tool_name, args_dict) in enumerate(validated_calls):
                        remaining_after = total_in_turn - idx_in_turn - 1
                        reserve_for_rest = remaining_after * _MIN_TURN_OBSERVATION_RESERVE

                        # 1. Soft batch overflow: do NOT add skipped calls to seen_readonly_calls
                        if idx_in_turn >= cfg.max_readonly_calls_per_turn:
                            skip_obs = json.dumps(
                                {
                                    "ok": False,
                                    "status_code": "BATCH_LIMIT_SKIPPED",
                                    "error": (
                                        f"Per-turn read-only tool limit "
                                        f"({cfg.max_readonly_calls_per_turn}) exceeded; "
                                        "re-issue in the next turn if still needed."
                                    ),
                                },
                                ensure_ascii=False,
                            )
                            turn_obs_chars += deliver(
                                AgentTraceStep(
                                    step_index=step,
                                    tool_name=tool_name,
                                    ok=False,
                                    status_code="BATCH_LIMIT_SKIPPED",
                                ),
                                skip_obs,
                                call_id,
                                idx_in_turn + 1,
                            )
                            continue

                        # 2. Duplicate suppression (single owner in BoundedAgentLoop)
                        dedup_key = _canonical_args_key(tool_name, args_dict)
                        if dedup_key in seen_readonly_calls:
                            dup_obs = json.dumps(
                                {
                                    "ok": True,
                                    "status_code": "DUPLICATE_SUPPRESSED",
                                    "note": (
                                        "Identical tool call already executed earlier in this "
                                        "session; reuse prior observation."
                                    ),
                                },
                                ensure_ascii=False,
                            )
                            turn_obs_chars += deliver(
                                AgentTraceStep(
                                    step_index=step,
                                    tool_name=tool_name,
                                    ok=True,
                                    status_code="DUPLICATE_SUPPRESSED",
                                    duplicate_suppressed=True,
                                ),
                                dup_obs,
                                call_id,
                                idx_in_turn + 1,
                            )
                            continue

                        # 3. Pre-execution turn output budget guard (preserve valid JSON envelopes)
                        if (
                            turn_obs_chars + _MIN_TURN_OBSERVATION_RESERVE + reserve_for_rest
                            > MAX_TURN_OBSERVATION_CHARS
                        ):
                            cap_obs = json.dumps(
                                {
                                    "ok": False,
                                    "status_code": "TURN_OUTPUT_BUDGET_EXCEEDED",
                                    "truncated": True,
                                    "error": (
                                        "Per-turn observation budget reached; "
                                        "re-issue in next turn."
                                    ),
                                },
                                ensure_ascii=False,
                            )
                            turn_obs_chars += deliver(
                                AgentTraceStep(
                                    step_index=step,
                                    tool_name=tool_name,
                                    ok=False,
                                    status_code="TURN_OUTPUT_BUDGET_EXCEEDED",
                                    truncated=True,
                                    reasons=("TURN_LIMIT",),
                                ),
                                cap_obs,
                                call_id,
                                idx_in_turn + 1,
                            )
                            continue

                        seen_readonly_calls.add(dedup_key)
                        try:
                            started = time.monotonic_ns()
                            try:
                                outcome = readonly_handler(step, call_id, tool_name, args_dict)
                            finally:
                                elapsed = time.monotonic_ns() - started
                                readonly_ns += elapsed
                        except RedactionError:
                            raise
                        except BudgetExceededError as exc:
                            return finish(
                                "BUDGET_EXCEEDED",
                                redact_log_text(str(exc)) or "Budget exceeded",
                                "BUDGET",
                            )

                        obs_json = outcome.observation_json
                        step_trace = replace(outcome.trace_step, elapsed_ms=elapsed // 1_000_000)
                        if (
                            turn_obs_chars + len(obs_json) + reserve_for_rest
                            > MAX_TURN_OBSERVATION_CHARS
                        ):
                            obs_json = json.dumps(
                                {
                                    "ok": step_trace.ok,
                                    "status_code": "TURN_OUTPUT_BUDGET_EXCEEDED",
                                    "truncated": True,
                                    "error": (
                                        "Observation exceeded remaining per-turn character "
                                        "budget; re-issue with a narrower scope next turn."
                                    ),
                                },
                                ensure_ascii=False,
                            )
                            step_trace = replace(
                                step_trace,
                                status_code="TURN_OUTPUT_BUDGET_EXCEEDED",
                                truncated=True,
                                reasons=(*step_trace.reasons, "TURN_LIMIT"),
                            )

                        turn_obs_chars += deliver(step_trace, obs_json, call_id, idx_in_turn + 1)
                    continue

                # Terminal tool turn
                submit_call_id, _, submit_args = validated_calls[0]
                t_sub = time.monotonic_ns()
                try:
                    parsed = cfg.terminal_schema.model_validate(submit_args)
                    clean_json = self.gateway.redact_json_text(parsed.model_dump_json())
                    candidate = cfg.terminal_schema.model_validate_json(clean_json, strict=True)
                except RedactionError:
                    raise
                except ValidationError as exc:
                    details = exc.errors(
                        include_input=False, include_context=False, include_url=False
                    )
                    trace.append(
                        AgentTraceStep(
                            step_index=step,
                            tool_name=cfg.terminal_tool_name,
                            ok=False,
                            status_code="INVALID_SCHEMA",
                            item_count=0,
                            elapsed_ms=(time.monotonic_ns() - t_sub) // 1_000_000,
                        )
                    )
                    if not is_last_step:
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": submit_call_id,
                                "content": json.dumps(
                                    {
                                        "ok": False,
                                        "status_code": "INVALID_SCHEMA",
                                        "errors": self.gateway.redact_text(str(details))[:1000],
                                    },
                                    ensure_ascii=False,
                                ),
                            }
                        )
                        continue
                    safe_errors = self.gateway.redact_text(
                        ", ".join(
                            f"{'.'.join(str(p) for p in err['loc']) or '<root>'}:{err['type']}"
                            for err in details[:5]
                        )
                    )[:240]
                    return finish(
                        "MAX_STEPS_EXCEEDED",
                        redact_log_text(
                            f"Exceeded max_steps ({cfg.max_steps}): final "
                            f"{cfg.terminal_tool_name} failed INVALID_SCHEMA ({safe_errors})"
                        ),
                        "MAX_STEPS",
                    )

            if candidate is None:
                continue

            last_payload = candidate
            if verifier_hook is None:
                trace.append(
                    AgentTraceStep(
                        step_index=step,
                        tool_name=cfg.terminal_tool_name,
                        ok=True,
                        status_code="OK",
                        item_count=1,
                        elapsed_ms=0,
                    )
                )
                return finish("SUBMITTED", None, None)

            t_vf = time.monotonic_ns()
            ver_res = verifier_hook(candidate)
            vf_elapsed = time.monotonic_ns() - t_vf
            verifier_ns += vf_elapsed
            last_verifier_data = ver_res.data
            last_verifier_failures = list(ver_res.failures)

            trace.append(
                AgentTraceStep(
                    step_index=step,
                    tool_name=cfg.terminal_tool_name,
                    ok=ver_res.passed,
                    status_code="OK" if ver_res.passed else ver_res.failure_status_code,
                    item_count=ver_res.item_count,
                    elapsed_ms=0,
                )
            )

            if ver_res.passed:
                return finish("SUBMITTED", None, None)

            # Verification failed -> mark rejection and allow bounded repair retries
            verifier_rejected_once = True
            if verifier_repairs_used < cfg.max_verifier_repairs and not is_last_step:
                verifier_repairs_used += 1
                last_step_was_verifier_repair = True
                redacted_failures = [self.gateway.redact_text(f) for f in ver_res.failures]
                if submit_call_id is not None:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": submit_call_id,
                            "content": json.dumps(
                                {
                                    "ok": False,
                                    "status_code": ver_res.failure_status_code,
                                    "failures": redacted_failures,
                                    "instruction": ver_res.repair_instruction,
                                },
                                ensure_ascii=False,
                            ),
                        }
                    )
                else:
                    failure_msg = "; ".join(redacted_failures)
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"Verification failed: {failure_msg}. {ver_res.repair_instruction}"
                            ),
                        }
                    )
                continue

            return finish(
                "VERIFIER_FAILED", "; ".join(ver_res.failures) or "Verification failed", "VERIFIER"
            )

        return finish(
            "MAX_STEPS_EXCEEDED",
            f"Exceeded max_steps ({cfg.max_steps}) without converged submission",
            "MAX_STEPS",
        )
