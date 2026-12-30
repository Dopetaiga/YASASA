"""Authoritative Fail-Closed security redaction boundary for yasasa."""

from .redaction import (
    EXEMPT_KEY_NAMES,
    HEADER_FIELD_PATTERN,
    REDACTED_TOKEN,
    REDACTION_POLICY_VERSION,
    RedactionError,
    Redactor,
    contains_credential_pattern,
    contains_unredacted_credential,
    extract_endpoint_secrets,
    redact_log_text,
)

__all__ = [
    "EXEMPT_KEY_NAMES",
    "HEADER_FIELD_PATTERN",
    "REDACTED_TOKEN",
    "REDACTION_POLICY_VERSION",
    "RedactionError",
    "Redactor",
    "contains_credential_pattern",
    "contains_unredacted_credential",
    "extract_endpoint_secrets",
    "redact_log_text",
]
