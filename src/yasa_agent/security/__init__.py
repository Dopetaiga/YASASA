"""Authoritative Fail-Closed security redaction boundary for YASA-Agent."""

from .redaction import (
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
