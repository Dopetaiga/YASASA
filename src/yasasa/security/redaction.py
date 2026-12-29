"""Authoritative Fail-Closed redactor for outbound LLM prompts, cache, logs, and reports."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, unquote, urlsplit

if TYPE_CHECKING:
    from ..config import Endpoint

REDACTION_POLICY_VERSION = "redaction_v4"
REDACTED_TOKEN = "[REDACTED]"

# Exact lowercase key-name exemptions ONLY (never substring/prefix/suffix matched,
# never includes key_id / access_key_id / aws_access_key_id, and never bypasses
# extra_secrets or _KNOWN_TOKEN_PREFIX).
EXEMPT_KEY_NAMES: frozenset[str] = frozenset(
    {
        "primary_key",
        "foreign_key",
        "cache_key",
        "sort_key",
        "public_key",
        "max_tokens",
        "token_count",
        "token_type",
        "access_token_ttl",
    }
)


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

_SECRET_KEY_NAME = (
    r"(?:[A-Za-z0-9_]*_(?:secret|password|passwd|token|key|key_id)"
    r"|password|passwd|secret|token|db_pass|key_id)"
)

_SECRET_VALUE = (
    r"""(?:os\.environ\.get\([^)\r\n]*\)"""
    r"""|os\.environ\[[^\]\r\n]*\]"""
    r"""|(?:os\.)?getenv\([^)\r\n]*\)"""
    r"""|\$\{[^}\r\n]+\}"""
    r"""|\[REDACTED\][^\s,;#}\]]*"""
    r"""|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'"""
    r"""|[^\s,;#}\[\]()]+)"""
)

# Matches quoted and unquoted YAML/TOML/code assignments for secret-bearing key names.
# Guards against ==, !=, <=, >=, =>, ::, and multiline block headers (e.g., `if secret:\n`).
_SECRET_LITERAL_ASSIGN = re.compile(
    rf"""(?<![A-Za-z0-9_])(?P<prefix>(?P<quote_k>["']?)"""
    rf"""(?P<key>{_SECRET_KEY_NAME})(?P=quote_k)[ \t]*"""
    r"""(?:(?<!:):(?!:)|(?<![!<>=])=(?!=))[ \t]*)"""
    rf"""(?P<value>{_SECRET_VALUE})""",
    re.IGNORECASE,
)

_BARE_NON_SECRET_LITERAL_RE = re.compile(
    r"^(?:true|false|null|none|nil|-?\d+(?:\.\d+)?)$",
    re.IGNORECASE,
)
_TYPE_ANNOTATION_NAMES: frozenset[str] = frozenset(
    {
        "str",
        "bytes",
        "int",
        "float",
        "bool",
        "dict",
        "list",
        "set",
        "tuple",
        "object",
        "any",
        "unknown",
        "string",
        "number",
        "boolean",
        "void",
        "never",
        "undefined",
    }
)
_INTERPOLATION_ONLY_RE = re.compile(r"^\$\{[^}\r\n]+\}$")
_ENV_REFERENCE_RE = re.compile(
    r"^(?:"
    r"os\.environ(?:\[|\.|(?:\s|$))"
    r"|os\.getenv\s*\("
    r"|getenv\s*\("
    r"|process\.env\."
    r"|import\.meta\.env\."
    r"|\$\{[^}\r\n]+\}$"
    r"|\$[A-Za-z_][A-Za-z0-9_]*$"
    r")",
    re.IGNORECASE,
)

_CREDENTIAL_DETECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PEM_BLOCK,
    _PEM_HEADER,
    _ASSIGNMENT,
    _KNOWN_TOKEN_PREFIX,
    _AUTH,
)


def _should_redact_secret_assignment(key: str, raw_value: str, *, followed_by: str = "") -> bool:
    """Return True iff a secret-key assignment holds an unredacted literal secret value."""
    normalized_key = key.strip("'\"").lower()
    if normalized_key in EXEMPT_KEY_NAMES:
        return False

    quoted = len(raw_value) >= 2 and raw_value[0] == raw_value[-1] and raw_value[0] in {"'", '"'}
    inner = raw_value[1:-1] if quoted else raw_value
    if not inner or inner == REDACTED_TOKEN:
        return False
    if _INTERPOLATION_ONLY_RE.match(inner):
        return False
    if not quoted:
        if _BARE_NON_SECRET_LITERAL_RE.match(inner) or _ENV_REFERENCE_RE.match(inner):
            return False
        if inner.lower() in _TYPE_ANNOTATION_NAMES:
            return False
        # Skip function-call expressions like `token = _active.set(...)` and f-strings `f"..."`.
        if followed_by == "(" or inner.startswith(('f"', "f'", 'r"', "r'", 'b"', "b'")):
            return False
        if raw_value == "f" and followed_by in {'"', "'"}:
            return False
    return True


def _match_followed_by(match: re.Match[str]) -> str:
    end = match.end()
    return match.string[end] if end < len(match.string) else ""


def _redact_secret_assign_match(match: re.Match[str]) -> str:
    """Callback shared with contains_unredacted_credential semantics for _SECRET_LITERAL_ASSIGN."""
    key = match.group("key")
    raw_value = match.group("value")
    if not _should_redact_secret_assignment(key, raw_value, followed_by=_match_followed_by(match)):
        return match.group(0)
    prefix = match.group("prefix")
    if len(raw_value) >= 2 and raw_value[0] == raw_value[-1] and raw_value[0] in {"'", '"'}:
        quote = raw_value[0]
        return f"{prefix}{quote}{REDACTED_TOKEN}{quote}"
    return f"{prefix}{REDACTED_TOKEN}"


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
    if any(pattern.search(text) is not None for pattern in _CREDENTIAL_DETECTION_PATTERNS):
        return True
    return any(
        _should_redact_secret_assignment(
            match.group("key"), match.group("value"), followed_by=_match_followed_by(match)
        )
        for match in _SECRET_LITERAL_ASSIGN.finditer(text)
    )


def contains_unredacted_credential(text: str, extra_secrets: Sequence[str] = ()) -> bool:
    """Recheck redacted output without treating bare header names or exempt keys as secrets."""
    if any(secret and secret in text for secret in extra_secrets):
        return True
    if any(pattern.search(text) for pattern in (_PEM_HEADER, _KNOWN_TOKEN_PREFIX, _BEARER)):
        return True
    for match in _ASSIGNMENT.finditer(text):
        value = match["value"]
        if value.startswith(("'", '"')):
            value = value[1:-1]
            value = re.sub(r"^(?:bearer|basic|token)\s+", "", value, flags=re.I)
        if value and value != REDACTED_TOKEN:
            return True
    for match in _SECRET_LITERAL_ASSIGN.finditer(text):
        if _should_redact_secret_assignment(
            match.group("key"), match.group("value"), followed_by=_match_followed_by(match)
        ):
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
        self._redacted_lines_count = 0
        self._redacted_files: set[str] = set()

    @property
    def redacted_lines_count(self) -> int:
        return self._redacted_lines_count

    @property
    def redacted_files_count(self) -> int:
        return len(self._redacted_files)

    def stats(self) -> tuple[int, int]:
        """Return (redacted_lines_count, redacted_files_count)."""
        return self._redacted_lines_count, len(self._redacted_files)

    def text(self, value: str, *, file_path: str | None = None) -> str:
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
            out = _SECRET_LITERAL_ASSIGN.sub(_redact_secret_assign_match, out)
            out = _AUTH.sub(REDACTED_TOKEN, out)
            out = self._labels.sub(REDACTED_TOKEN, out)
            if out != value:
                orig_lines = value.splitlines()
                new_lines = out.splitlines()
                diff = sum(1 for a, b in zip(orig_lines, new_lines, strict=False) if a != b) + abs(
                    len(orig_lines) - len(new_lines)
                )
                self._redacted_lines_count += max(1, diff)
                if file_path is not None:
                    self._redacted_files.add(file_path)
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
