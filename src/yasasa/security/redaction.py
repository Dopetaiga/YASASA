"""Authoritative Fail-Closed redactor for outbound LLM prompts, cache, logs, and reports."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, unquote, urlsplit

if TYPE_CHECKING:
    from ..config import Endpoint

REDACTION_POLICY_VERSION = "redaction_v3"
REDACTED_TOKEN = "[REDACTED]"


class RedactionError(RuntimeError):
    """Terminating Fail-Closed error raised when redaction fails; forbids retry or write."""


HEADER_FIELD_PATTERN = re.compile(r"authorization|(?:x[-_])?api[-_]?key", re.I)

_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)

# Handles quoted values containing spaces/escaped quotes and auth schemes beyond Bearer.
_ASSIGNMENT = re.compile(
    rf"""(?<![A-Za-z0-9])(?:{HEADER_FIELD_PATTERN.pattern})["']?\s*[:=]\s*"""
    r"""(?:(?:bearer|basic|token)\s+)?"""
    r"""(?P<value>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;}"']+)""",
    re.IGNORECASE,
)

_BEARER = re.compile(r"\bbearer\s+[a-z0-9._~+/=-]+", re.IGNORECASE)
_AUTH = re.compile(
    r"""(?ix)\b(?:authorization|(?:x[-_])?api[-_]?key)\b"""
    r"""(?:["']?\s*[:=]\s*["']?(?:bearer\s+|basic\s+|token\s+)?[^\s"',;}]+)?"""
    rf"""|{_BEARER.pattern}"""
)

# Matches sk- tokens >= 5 chars (covers short test sentinels like sk-first) plus major prefixes.
_KNOWN_TOKEN_PREFIX = re.compile(
    r"(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9_-]{5,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})",
    re.IGNORECASE,
)

_SECRET_LITERAL_ASSIGN = re.compile(
    r"""(?i)(\b(?:password|passwd|secret_key|secret|client_secret|access_token|refresh_token|private_key|db_pass)\b\s*[:=]\s*)"""
    r"""(?P<value>"[^"\r\n]+"|'[^'\r\n]+')"""
)

_CREDENTIAL_DETECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PEM_BLOCK,
    _PEM_HEADER,
    _ASSIGNMENT,
    _KNOWN_TOKEN_PREFIX,
    _SECRET_LITERAL_ASSIGN,
    _AUTH,
)


def extract_endpoint_secrets(
    endpoints: Iterable[Endpoint],
    *,
    extra_secrets: Sequence[str] = (),
) -> tuple[tuple[str, ...], frozenset[str]]:
    """Extract all credential literals and secret field names uniformly from endpoints."""
    secrets: set[str] = set()
    names: set[str] = set()
    for endpoint in endpoints:
        url = urlsplit(str(endpoint.base_url))
        secrets.update(value for _, value in parse_qsl(url.query) if value)
        secrets.update(unquote(value) for value in (url.password, url.fragment) if value)
        if endpoint.api_key:
            val = endpoint.api_key.get_secret_value()
            if val:
                secrets.add(val)
        names.update(endpoint.headers)
        names.update(endpoint.params)
        for field in (*endpoint.headers.values(), *endpoint.params.values()):
            value = field.get_secret_value()
            if not value:
                continue
            secrets.add(value)
            if value.lower().startswith(("bearer ", "basic ", "token ")):
                inner = value.split(" ", 1)[1].strip()
                if inner:
                    secrets.add(inner)
    for secret in extra_secrets:
        if secret:
            secrets.add(secret)
    sorted_secrets = tuple(sorted(filter(None, secrets), key=len, reverse=True))
    field_names = frozenset(
        {name.casefold() for name in names} | {"authorization", "api_key", "api-key", "x-api-key"}
    )
    return sorted_secrets, field_names


def contains_credential_pattern(text: str) -> bool:
    """Return True if text contains any credential/secret pattern (used to reject patches)."""
    return any(pattern.search(text) is not None for pattern in _CREDENTIAL_DETECTION_PATTERNS)


def contains_unredacted_credential(text: str, extra_secrets: Sequence[str] = ()) -> bool:
    """Recheck redacted output without treating bare header names as credentials."""
    if any(secret and secret in text for secret in extra_secrets):
        return True
    if any(pattern.search(text) for pattern in (_PEM_HEADER, _KNOWN_TOKEN_PREFIX, _BEARER)):
        return True
    for pattern in (_ASSIGNMENT, _SECRET_LITERAL_ASSIGN):
        for match in pattern.finditer(text):
            value = match["value"]
            if value.startswith(("'", '"')):
                value = value[1:-1]
                if pattern is _ASSIGNMENT:
                    value = re.sub(r"^(?:bearer|basic|token)\s+", "", value, flags=re.I)
            if value and value != REDACTED_TOKEN:
                return True
    return False


class Redactor:
    """Fail-Closed unified redactor protecting configured secrets regardless of length."""

    def __init__(self, endpoints: Iterable[Endpoint], *, extra_secrets: Sequence[str] = ()):
        self._secrets, self._fields = extract_endpoint_secrets(
            endpoints, extra_secrets=extra_secrets
        )
        self._labels = re.compile(
            r"(?<!\w)(?:" + "|".join(map(re.escape, sorted(self._fields))) + r")(?=\s*[:=])",
            re.IGNORECASE,
        )

    def text(self, value: str) -> str:
        try:
            out = value
            # Configured endpoint credentials & explicit extra_secrets: global replacement
            # regardless of length (longest-first to avoid partial replacement artifacts).
            for secret in self._secrets:
                out = out.replace(secret, REDACTED_TOKEN)
            out = _PEM_BLOCK.sub(REDACTED_TOKEN, out)
            out = _PEM_HEADER.sub(REDACTED_TOKEN, out)
            out = _ASSIGNMENT.sub(REDACTED_TOKEN, out)
            out = _KNOWN_TOKEN_PREFIX.sub(REDACTED_TOKEN, out)
            out = _SECRET_LITERAL_ASSIGN.sub(rf"\1'{REDACTED_TOKEN}'", out)
            out = _AUTH.sub(REDACTED_TOKEN, out)
            out = self._labels.sub(REDACTED_TOKEN, out)
            return out
        except RedactionError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RedactionError(f"Redaction failed: {type(exc).__name__}") from None

    def _clean(self, value: object) -> object:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self._clean(item) for item in value]
        if isinstance(value, dict):
            return {
                self.text(str(k)): self._clean(v)
                for k, v in value.items()
                if str(k).casefold() not in self._fields
            }
        return value

    def json_text(self, value: str) -> str:
        # Decode escapes before looking for secrets, and preserve JSON quoting.
        try:
            decoded = json.loads(value)
        except (ValueError, RecursionError):
            return self.text(value)
        clean = self._clean(decoded)
        if clean == decoded:
            return value
        return json.dumps(clean, ensure_ascii=False, separators=(",", ":"))


_DEFAULT_REDACTOR = Redactor(())


def redact_log_text(text: str, *, extra_secrets: Sequence[str] = ()) -> str:
    """Unified log/diagnostic text redaction entry point."""
    if not extra_secrets:
        return _DEFAULT_REDACTOR.text(text)
    return Redactor((), extra_secrets=extra_secrets).text(text)
