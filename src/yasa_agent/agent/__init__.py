"""Reusable immutable bounded multi-step tool-calling agent runtime."""

from .loop import (
    AGENT_LOOP_VERSION,
    MAX_RAW_TOOL_CALLS_PER_TURN,
    MAX_READONLY_CALLS_PER_TURN,
    MAX_TURN_OBSERVATION_CHARS,
    BoundedAgentLoop,
)
from .types import (
    AgentLoopConfig,
    AgentLoopOutcome,
    AgentToolObservation,
    AgentTraceStep,
    TerminatedReason,
    VerifierResult,
)

__all__ = [
    "AGENT_LOOP_VERSION",
    "AgentLoopConfig",
    "AgentLoopOutcome",
    "AgentToolObservation",
    "AgentTraceStep",
    "BoundedAgentLoop",
    "MAX_RAW_TOOL_CALLS_PER_TURN",
    "MAX_READONLY_CALLS_PER_TURN",
    "MAX_TURN_OBSERVATION_CHARS",
    "TerminatedReason",
    "VerifierResult",
]
