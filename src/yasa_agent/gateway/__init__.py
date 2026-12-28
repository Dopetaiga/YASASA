"""Public interface for synchronous structured & tool-calling model gateway."""

from .budget import BudgetTracker, estimate_messages_tokens
from .cache import (
    CacheContext,
    GatewayCache,
    GatewayResponse,
    compute_finding_rule_hash,
)
from .client import (
    TieredModelGateway,
    ToolTurnResult,
    endpoint_trust_domain,
    is_loopback_endpoint,
    strip_markdown_fences,
)
from .errors import BudgetExceededError, ModelGatewayError, SchemaValidationFailedError
from .redaction import REDACTION_POLICY_VERSION, RedactionError, Redactor

__all__ = [
    "REDACTION_POLICY_VERSION",
    "BudgetExceededError",
    "BudgetTracker",
    "CacheContext",
    "GatewayCache",
    "GatewayResponse",
    "ModelGatewayError",
    "RedactionError",
    "Redactor",
    "SchemaValidationFailedError",
    "TieredModelGateway",
    "ToolTurnResult",
    "compute_finding_rule_hash",
    "endpoint_trust_domain",
    "estimate_messages_tokens",
    "is_loopback_endpoint",
    "strip_markdown_fences",
]
