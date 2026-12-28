"""Internal Pydantic v2 response schemas for PRE_FILTER and CRITIC LLM stages."""

from __future__ import annotations

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..models import ChecklistItem, ToolTraceStep
from ..models.contracts import Line, NonBlank


class _StageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, hide_input_in_errors=True)


class PreFilterResponse(_StageResponse):
    drop_as_false_positive: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: NonBlank
    cited_file: str | None = None
    cited_line: Line | None = None


class CriticCitationPayload(_StageResponse):
    file_path: NonBlank
    start_line: Line
    end_line: Line
    symbol_or_quote: NonBlank
    reason: NonBlank

    @model_validator(mode="after")
    def check_range(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self


class CriticResponse(_StageResponse):
    status: Literal["HIGH_CONFIDENCE", "FALSE_POSITIVE", "NEEDS_REVIEW_UNVERIFIED"]
    confidence: float = Field(ge=0.0, le=1.0)
    falsification_summary: NonBlank
    evidence: list[CriticCitationPayload] = Field(default_factory=list)
    checklist: list[ChecklistItem] = Field(default_factory=list)
    remediation_suggestion: NonBlank


class CachedAgentSession(_StageResponse):
    """Persisted payload for a completed bounded Critic Agent investigation."""

    critic_response: CriticResponse
    investigation_trace: list[ToolTraceStep] = Field(default_factory=list)
    had_hallucination_rejection: bool = False
