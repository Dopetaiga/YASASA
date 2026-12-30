"""Optional Stage 6 FALSIFIER: single-shot devil's-advocate review for CONFIRMED items only."""

from __future__ import annotations

import json
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..caseboard.schemas import MAX_VERDICT_SUMMARY_CHARS, HypothesisRecord, clamp_redacted_text
from ..gateway import ModelGatewayError, SchemaValidationFailedError, TieredModelGateway
from ..gateway.errors import BudgetExceededError
from ..security import RedactionError, redact_log_text
from .investigator import HypothesisInvestigationResult
from .scoped_budget import ScopedBudgetExceededError, ScopedBudgetView


class FalsifierResponse(BaseModel):
    """Structured outcome from one falsification attempt on a CONFIRMED hypothesis."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    still_confirmed: bool
    reason: str = Field(min_length=1, max_length=600)
    confidence: float = Field(ge=0.0, le=1.0)


def run_falsifier_pass(
    gateway: TieredModelGateway | None,
    *,
    hypotheses_by_id: dict[str, HypothesisRecord],
    results: Sequence[HypothesisInvestigationResult],
    falsifier_budget: ScopedBudgetView,
    max_output_tokens: int | None = None,
) -> list[HypothesisInvestigationResult]:
    """Run at most 1 falsification review per CONFIRMED hypothesis under Quota B (15%).

    Failures, timeouts, or budget caps leave the entry as NEEDS_REVIEW rather than
    aborting publication. RedactionError ALWAYS propagates Fail-Closed.
    """
    if gateway is None or not gateway.routes_for_tier("strong"):
        return [
            _downgrade_to_needs_review(r, "FALSIFIER_UNAVAILABLE") if r.status == "CONFIRMED" else r
            for r in results
        ]

    updated: list[HypothesisInvestigationResult] = []
    for res in results:
        if res.status != "CONFIRMED":
            updated.append(res)
            continue

        hyp = hypotheses_by_id.get(res.hypothesis_id)
        if hyp is None:
            updated.append(res)
            continue

        if not falsifier_budget.can_start_work(min_tokens=1, min_calls=1):
            updated.append(_downgrade_to_needs_review(res, "FALSIFIER_BUDGET_EXHAUSTED"))
            continue

        payload = {
            "title": hyp.title,
            "vuln_class": hyp.vuln_class,
            "attacker_premise": hyp.attacker_premise,
            "verdict_summary": res.verdict_summary,
            "verified_evidence": [
                {
                    "file": ev.file_path,
                    "lines": f"{ev.start_line}-{ev.end_line}",
                    "quote": ev.symbol_or_quote,
                }
                for ev in res.evidence
                if ev.verified
            ],
        }
        prompt = (
            "You are a defensive FALSIFIER trying to disprove a CONFIRMED static security claim.\n"
            "Inspect only the provided verified facts and decide whether a concrete barrier "
            "(framework safety, strict validation, non-attacker reachability) defeats the claim.\n"
            "Respond strictly matching FalsifierResponse JSON schema.\n\n"
            f"```json\n{json.dumps(payload, ensure_ascii=False, indent=2)}\n```"
        )
        try:
            with falsifier_budget.bind_gateway(gateway):
                resp = gateway.call_structured(
                    "strong",
                    prompt,
                    FalsifierResponse,
                    cache_context=None,
                    max_output_tokens=max_output_tokens,
                    temperature=0.0,
                    store_in_cache=False,
                )
        except RedactionError:
            raise
        except (
            ScopedBudgetExceededError,
            BudgetExceededError,
            ModelGatewayError,
            SchemaValidationFailedError,
            ValidationError,
        ) as exc:
            updated.append(
                _downgrade_to_needs_review(res, redact_log_text(f"FALSIFIER_FAILED: {exc}")[:200])
            )
            continue

        if resp.data.still_confirmed:
            updated.append(
                HypothesisInvestigationResult(
                    **{
                        **{f: getattr(res, f) for f in res.__dataclass_fields__},
                        "confidence": resp.data.confidence,
                        "tokens_used": res.tokens_used + resp.total_tokens,
                        "llm_calls_used": res.llm_calls_used + 1,
                    }
                )
            )
        else:
            updated.append(
                HypothesisInvestigationResult(
                    **{
                        **{f: getattr(res, f) for f in res.__dataclass_fields__},
                        "status": "NEEDS_REVIEW",
                        "confidence": resp.data.confidence,
                        "verdict_summary": clamp_redacted_text(
                            f"[FALSIFIER] {resp.data.reason}", MAX_VERDICT_SUMMARY_CHARS
                        ),
                        "error_reason": "FALSIFIER_DISPUTED",
                        "tokens_used": res.tokens_used + resp.total_tokens,
                        "llm_calls_used": res.llm_calls_used + 1,
                    }
                )
            )

    return updated


def _downgrade_to_needs_review(
    res: HypothesisInvestigationResult,
    reason: str,
) -> HypothesisInvestigationResult:
    return HypothesisInvestigationResult(
        **{
            **{f: getattr(res, f) for f in res.__dataclass_fields__},
            "status": "NEEDS_REVIEW",
            "error_reason": reason[:200],
        }
    )
