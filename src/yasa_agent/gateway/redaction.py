"""Backwards-compatible re-exports of the authoritative security redaction module."""

from ..security.redaction import (
    HEADER_FIELD_PATTERN,
    REDACTED_TOKEN,
    REDACTION_POLICY_VERSION,
    RedactionError,
    Redactor,
    contains_credential_pattern,
    extract_endpoint_secrets,
    redact_log_text,
)

__all__ = [
    "HEADER_FIELD_PATTERN",
    "REDACTED_TOKEN",
    "REDACTION_POLICY_VERSION",
    "RedactionError",
    "Redactor",
    "contains_credential_pattern",
    "extract_endpoint_secrets",
    "redact_log_text",
]
