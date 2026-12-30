"""Authoritative Fail-Closed redactor for outbound LLM prompts, cache, logs, and reports."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from pathlib import PurePosixPath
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

_STANDARD_HEADER_KEYS: frozenset[str] = frozenset(
    {"authorization", "api_key", "api-key", "x-api-key"}
)

_CODE_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
)


class RedactionError(RuntimeError):
    """Terminating Fail-Closed error raised when redaction fails; forbids retry or write."""


HEADER_FIELD_PATTERN = re.compile(r"authorization|(?:x[-_])?api[-_]?key", re.I)

_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_PEM_HEADER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)

# String literals: triple-quoted (for secret assignments), prefixed (r/b/f/u), plain, and backtick.
_TRIPLE_STRING_SRC = (
    r'[rRbBfFuU]{0,2}(?:"{3}(?:(?!"{3})[\s\S])*?"{3}|\'{3}(?:(?!\'{3})[\s\S])*?\'{3})'
)
_PREFIXED_STRING_SRC = (
    r"""[rRbBfFuU]{1,2}"(?:\\.|[^"\\\r\n])*"|[rRbBfFuU]{1,2}'(?:\\.|[^'\\\r\n])*'"""
)
_PLAIN_STRING_SRC = r""""(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'"""
_BACKTICK_STRING_SRC = r"""`(?:\\.|[^`\\])*`"""
_STRING_LITERAL_SRC = rf"""(?:{_PREFIXED_STRING_SRC}|{_PLAIN_STRING_SRC}|{_BACKTICK_STRING_SRC})"""
_SECRET_ASSIGN_STRING_SRC = rf"""(?:{_TRIPLE_STRING_SRC}|{_STRING_LITERAL_SRC})"""

# Strict env-lookup expressions (1-arg OR already-redacted 2-arg with optional default= / ws).
# Never matches os.environ.fake_secret123 or getenv(real_secret).
_REDACTED_FALLBACK_ARG_SRC = (
    r"""(?:default\s*=\s*)?"""
    r"""(?:[rRbBfFuU]{0,2}"\[REDACTED\]"|[rRbBfFuU]{0,2}'\[REDACTED\]'|`\[REDACTED\]`)"""
)
_STRICT_ENV_CALL_SRC = (
    r"""(?:os\.environ\[[^\]\r\n]+\]"""
    r"""|(?:os\.environ\.get|(?:os\.)?getenv)\(\s*(?:"[^"\r\n]+"|'[^'\r\n]+')"""
    rf"""(?:\s*,\s*{_REDACTED_FALLBACK_ARG_SRC})?\s*\))"""
)
_JS_ENV_ACCESS_SRC = (
    r"""(?:process|import\.meta)\.env"""
    r"""(?:\?\.\[(?:"[^"\r\n]+"|'[^'\r\n]+')\]"""
    r"""|\[(?:"[^"\r\n]+"|'[^'\r\n]+')\]"""
    r"""|\?\.[A-Za-z_][A-Za-z0-9_]*"""
    r"""|\.[A-Za-z_][A-Za-z0-9_]*)"""
)

# Value alternatives shared by _ASSIGNMENT and _SECRET_LITERAL_ASSIGN (identical terminators!).
_SHARED_VALUE_SRC = (
    rf"""(?:{_STRICT_ENV_CALL_SRC}"""
    rf"""|{_JS_ENV_ACCESS_SRC}"""
    r"""|\$\{[^}\r\n]+\}"""
    rf"""|{_STRING_LITERAL_SRC}"""
    r"""|[^\s]+)"""
)
_SECRET_VALUE_SRC = (
    rf"""(?:{_STRICT_ENV_CALL_SRC}"""
    rf"""|{_JS_ENV_ACCESS_SRC}"""
    r"""|\$\{[^}\r\n]+\}"""
    rf"""|{_SECRET_ASSIGN_STRING_SRC}"""
    r"""|[^\s]+)"""
)

# Handles quoted values, auth schemes, env lookups, and horizontal whitespace ONLY.
_ASSIGNMENT = re.compile(
    r"""(?<![A-Za-z0-9_])(?P<prefix>(?P<quote_k>["']?)"""
    rf"""(?:{HEADER_FIELD_PATTERN.pattern})(?P=quote_k)[ \t]*"""
    r"""(?:(?<!:):(?!:)|(?<![!<>=])=(?!=))[ \t]*"""
    r"""(?P<scheme>(?:bearer|basic|token)[ \t]+)?)"""
    rf"""(?P<value>{_SHARED_VALUE_SRC})""",
    re.IGNORECASE,
)

# Matches literal Bearer tokens while ignoring [REDACTED] and template placeholders like {token}.
_BEARER = re.compile(
    r"""\b(?P<scheme>bearer[ \t]+)(?!\[REDACTED\b)(?!\{)(?P<value>[A-Za-z0-9._~+/=-]+)""",
    re.IGNORECASE,
)

# Matches major token prefixes including Stripe-style sk_live_ / sk_test_.
_KNOWN_TOKEN_PREFIX = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk_(?:live|test)_[A-Za-z0-9_-]{5,}"
    r"|sk-[A-Za-z0-9_-]{5,}"
    r"|ghp_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r")",
    re.IGNORECASE,
)

_SECRET_KEY_NAME = (
    r"(?:[A-Za-z0-9_-]*[-_](?:secret|password|passwd|token|key|key[-_]id|access[-_]key)"
    r"|password|passwd|secret|token|db[-_]pass|key[-_]id)"
)
_SECRET_KEY_FULL_RE = re.compile(rf"^{_SECRET_KEY_NAME}$", re.IGNORECASE)

# Secret-like env var names for standalone fallback checks (explicitly excludes PWD / TOKEN_TYPE /
# MAX_TOKENS / TOKEN_COUNT / ACCESS_TOKEN_TTL).
_SECRET_ENV_NAME_RE = re.compile(
    r"(?:SECRET|PASSWORD|PASSWD|(?<![A-Za-z0-9])PASS(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])PW(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])TOKEN(?![A-Za-z0-9])|_TOKEN\b|TOKEN_"
    r"|API[-_]?KEY|ACCESS[-_]?KEY|PRIVATE[-_]?KEY|KEY[-_]?ID)",
    re.IGNORECASE,
)

# Hardcoded fallback string literals in env lookups (supports default=, multiline parens, JS ?./[],
# backtick literals, and || / ?? / or operators).
_ENV_FALLBACK_RE = re.compile(
    r"""(?P<prefix>"""
    r"""(?:os\.environ\.get|(?:os\.)?getenv)\(\s*"""
    r"""(?P<env_q>["'])(?P<env_name_call>[^"'\r\n]+)(?P=env_q)\s*,\s*(?:default\s*=\s*)?"""
    r"""|(?:(?:os\.environ\.get|(?:os\.)?getenv)\(\s*"""
    r"""(?P<env_q2>["'])(?P<env_name_or>[^"'\r\n]+)(?P=env_q2)\s*\)"""
    r"""|os\.environ\[\s*"""
    r"""(?P<env_q3>["'])(?P<env_name_idx>[^"'\r\n]+)(?P=env_q3)\s*\])[ \t]+or[ \t]+"""
    r"""|(?:process|import\.meta)\.env"""
    r"""(?:\?\.\[(?P<env_q4>["'])(?P<env_name_js_ob>[^"'\r\n]+)(?P=env_q4)\]"""
    r"""|\[(?P<env_q5>["'])(?P<env_name_js_b>[^"'\r\n]+)(?P=env_q5)\]"""
    r"""|\?\.(?P<env_name_js_opt>[A-Za-z_][A-Za-z0-9_]*)"""
    r"""|\.(?P<env_name_js>[A-Za-z_][A-Za-z0-9_]*))"""
    r"""[ \t]*(?:\|\||\?\?)[ \t]*"""
    rf""")(?P<value>{_STRING_LITERAL_SRC})""",
    re.IGNORECASE,
)

# Matches quoted, triple-quoted, backtick, and unquoted YAML/TOML/code secret assignments.
# Uses horizontal whitespace [ \t]* only to prevent eating newlines or matching block headers.
_SECRET_LITERAL_ASSIGN = re.compile(
    rf"""(?<![A-Za-z0-9_-])(?P<prefix>(?P<quote_k>["']?)"""
    rf"""(?P<key>{_SECRET_KEY_NAME})(?P=quote_k)[ \t]*"""
    r"""(?P<sep>(?<!:):(?!:)|(?<![!<>=])=(?!=))[ \t]*)"""
    rf"""(?P<value>{_SECRET_VALUE_SRC})""",
    re.IGNORECASE,
)

_BARE_BOOL_OR_NULL_RE = re.compile(r"^(?:true|false|null|none|nil)$", re.IGNORECASE)
_INTERPOLATION_ONLY_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_.]*\}$")
_INTERPOLATION_WITH_DEFAULT_RE = re.compile(
    r"^(?P<head>\$\{[A-Za-z_][A-Za-z0-9_.]*(?::-|:=|-))(?P<default>[^}\r\n]+)(?P<tail>\})$"
)
_STRICT_ENV_REF_RE = re.compile(
    r"^(?:"
    rf"{_STRICT_ENV_CALL_SRC}"
    rf"|{_JS_ENV_ACCESS_SRC}"
    r"|\$\{[A-Za-z_][A-Za-z0-9_.]*\}"
    r"|\$\{[A-Za-z_][A-Za-z0-9_.]*(?::-|:=|-)\[REDACTED\]\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*"
    r")$",
    re.IGNORECASE,
)
_TRIPLE_LIT_PARTS_RE = re.compile(
    r"""^(?P<str_prefix>[rRbBfFuU]{0,2})(?P<quote>"{3}|'{3})(?P<inner>.*)(?P=quote)$""",
    re.DOTALL,
)
_STRING_LIT_PARTS_RE = re.compile(
    r"""^(?P<str_prefix>[rRbBfFuU]{0,2})(?P<quote>["'`])(?P<inner>.*)(?P=quote)$""",
    re.DOTALL,
)
_CONTROL_FLOW_HEADER_RE = re.compile(r"^[ \t]*(?:if|elif|case)\b")
_PYTHON_JS_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "pass",
        "raise",
        "break",
        "continue",
        "await",
        "yield",
        "not",
        "and",
        "or",
        "in",
        "is",
        "lambda",
        "def",
        "class",
        "import",
        "from",
        "if",
        "else",
        "elif",
    }
)
_CODE_IDENT_OR_TYPE_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_.]*(?:\[[^\]\r\n]*\])?)$",
)
_IDENT_DOTTED_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_CALL_EXPR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\([^)\r\n]*\)$")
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
_BARE_X_API_KEY = re.compile(r"\bx[-_]api[-_]?key\b", re.IGNORECASE)
_NUMERIC_LITERAL_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_CREDENTIAL_DETECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PEM_BLOCK,
    _PEM_HEADER,
    _KNOWN_TOKEN_PREFIX,
)


def _is_code_file(file_path: str | None) -> bool:
    if not file_path:
        return False
    return PurePosixPath(file_path.replace("\\", "/")).suffix.lower() in _CODE_FILE_EXTENSIONS


def _validated_code_file_path(raw: object) -> str | None:
    """Validate a tool-JSON file_path is relative, non-traversal, and a known code extension."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or "\x00" in cleaned:
        return None
    if ".." in PurePosixPath(cleaned).parts:
        return None
    return cleaned if _is_code_file(cleaned) else None


def _split_unquoted_trailing(raw_value: str) -> tuple[str, str]:
    """Split trailing delimiters (`,`, `;`, `:`, unmatched `)`/`]`/`}`) identically everywhere."""
    core = raw_value
    trailing_chars: list[str] = []
    while core:
        last = core[-1]
        if last in {",", ";", ":"}:
            trailing_chars.append(last)
            core = core[:-1]
        elif last == ")" and core.count(")") > core.count("("):
            trailing_chars.append(last)
            core = core[:-1]
        elif last == "]" and core.count("]") > core.count("["):
            trailing_chars.append(last)
            core = core[:-1]
        elif last == "}" and core.count("}") > core.count("{"):
            trailing_chars.append(last)
            core = core[:-1]
        else:
            break
    trailing_chars.reverse()
    return core, "".join(trailing_chars)


def _parse_string_literal(raw_value: str) -> tuple[str, str, str] | None:
    """Return (prefix, quote, inner) for triple, single, double, or backtick string literals."""
    tm = _TRIPLE_LIT_PARTS_RE.match(raw_value)
    if tm:
        return tm.group("str_prefix"), tm.group("quote"), tm.group("inner")
    m = _STRING_LIT_PARTS_RE.match(raw_value)
    if not m:
        return None
    return m.group("str_prefix"), m.group("quote"), m.group("inner")


def _is_literal_string_secret(str_prefix: str, quote: str, inner: str) -> bool:
    """Return True if a quoted/prefixed/backtick string literal holds a static secret value."""
    if not inner or inner == REDACTED_TOKEN:
        return False
    if _INTERPOLATION_ONLY_RE.match(inner):
        return False
    m_def = _INTERPOLATION_WITH_DEFAULT_RE.match(inner)
    if m_def:
        return m_def.group("default") != REDACTED_TOKEN
    if quote == "`" and "${" in inner and "}" in inner:
        return False
    if "f" in str_prefix.lower() and "{" in inner and "}" in inner:
        return False
    return True


def _redact_string_inner(str_prefix: str, quote: str, inner: str) -> str:
    m_def = _INTERPOLATION_WITH_DEFAULT_RE.match(inner)
    if m_def:
        return (
            f"{str_prefix}{quote}{m_def.group('head')}{REDACTED_TOKEN}{m_def.group('tail')}{quote}"
        )
    return f"{str_prefix}{quote}{REDACTED_TOKEN}{quote}"


def _is_on_control_flow_header(match: re.Match[str]) -> bool:
    line_start = match.string.rfind("\n", 0, match.start()) + 1
    before_on_line = match.string[line_start : match.start()]
    return bool(_CONTROL_FLOW_HEADER_RE.match(before_on_line))


def _is_code_reference_or_type(core: str, *, sep: str) -> bool:
    """Return True for non-numeric code identifiers, member refs, and type annotations."""
    if _NUMERIC_LITERAL_RE.match(core):
        return False
    if core.startswith("os.environ.") and not core.startswith("os.environ.get("):
        return False
    if sep == "=" and _CALL_EXPR_RE.match(core):
        callee = core.split("(", 1)[0]
        if callee.lower() in {"getenv", "os.getenv"}:
            return False
        return bool(_IDENT_DOTTED_RE.match(callee))
    return bool(_CODE_IDENT_OR_TYPE_RE.match(core))


def _should_redact_header_assignment(
    raw_value: str,
    *,
    scheme_present: bool,
    is_code_file: bool,
) -> tuple[bool, str, str]:
    """Return (should_redact, replacement_core, trailing) for _ASSIGNMENT."""
    str_parts = _parse_string_literal(raw_value)
    if str_parts is not None:
        str_prefix, quote, inner = str_parts
        if not scheme_present:
            m_inner_scheme = re.match(r"^(?:bearer|basic|token)[ \t]+(.*)$", inner, re.I)
            if m_inner_scheme:
                scheme_word = inner[: m_inner_scheme.start(1)]
                rest = m_inner_scheme.group(1)
                if not rest or rest == REDACTED_TOKEN or _INTERPOLATION_ONLY_RE.match(rest):
                    return False, raw_value, ""
                if (quote == "`" or "f" in str_prefix.lower()) and "{" in rest and "}" in rest:
                    return False, raw_value, ""
                return True, f"{str_prefix}{quote}{scheme_word}{REDACTED_TOKEN}{quote}", ""
        if not _is_literal_string_secret(str_prefix, quote, inner):
            return False, raw_value, ""
        return True, _redact_string_inner(str_prefix, quote, inner), ""

    core, trailing = _split_unquoted_trailing(raw_value)
    if not core or core == REDACTED_TOKEN or _INTERPOLATION_ONLY_RE.match(core):
        return False, core, trailing
    m_def = _INTERPOLATION_WITH_DEFAULT_RE.match(core)
    if m_def:
        if m_def.group("default") == REDACTED_TOKEN:
            return False, core, trailing
        return True, f"{m_def.group('head')}{REDACTED_TOKEN}{m_def.group('tail')}", trailing
    if _STRICT_ENV_REF_RE.match(core) or _BARE_BOOL_OR_NULL_RE.match(core):
        return False, core, trailing
    if core.lower() in _TYPE_ANNOTATION_NAMES or core in _PYTHON_JS_KEYWORDS:
        return False, core, trailing
    if is_code_file and _is_code_reference_or_type(core, sep="="):
        return False, core, trailing
    return True, REDACTED_TOKEN, trailing


def _redact_assignment_match(match: re.Match[str], *, is_code_file: bool) -> str:
    scheme_present = bool(match.group("scheme"))
    should, replacement, trailing = _should_redact_header_assignment(
        match.group("value"),
        scheme_present=scheme_present,
        is_code_file=is_code_file,
    )
    if not should:
        return match.group(0)
    # Preserve key/prefix in source code files; collapse whole header assignment in logs/reports.
    if is_code_file:
        return f"{match.group('prefix')}{replacement}{trailing}"
    return f"{REDACTED_TOKEN}{trailing}"


def _should_redact_secret_assignment(
    key: str,
    raw_value: str,
    *,
    sep: str = ":",
    quoted_key: bool = False,
    is_code_file: bool = False,
    on_control_flow_header: bool = False,
) -> tuple[bool, str, str]:
    """Return (should_redact, replacement_core, trailing) shared across text & recheck."""
    normalized_key = key.strip("'\"").lower()
    if normalized_key in EXEMPT_KEY_NAMES or on_control_flow_header:
        return False, raw_value, ""

    str_parts = _parse_string_literal(raw_value)
    if str_parts is not None:
        str_prefix, quote, inner = str_parts
        if not _is_literal_string_secret(str_prefix, quote, inner):
            return False, raw_value, ""
        return True, _redact_string_inner(str_prefix, quote, inner), ""

    core, trailing = _split_unquoted_trailing(raw_value)
    if not core or core == REDACTED_TOKEN or core in {"[]", "{}"}:
        return False, core, trailing
    if _INTERPOLATION_ONLY_RE.match(core):
        return False, core, trailing
    m_def = _INTERPOLATION_WITH_DEFAULT_RE.match(core)
    if m_def:
        if m_def.group("default") == REDACTED_TOKEN:
            return False, core, trailing
        return True, f"{m_def.group('head')}{REDACTED_TOKEN}{m_def.group('tail')}", trailing
    if _BARE_BOOL_OR_NULL_RE.match(core) or _STRICT_ENV_REF_RE.match(core):
        return False, core, trailing
    # In code files, leave unquoted structural list/dict starts intact (e.g., `secret: [a, b]`).
    if is_code_file and (
        (core.startswith("[") and not core.startswith("[REDACTED")) or core.startswith("{")
    ):
        return False, raw_value, ""
    if core.lower() in _TYPE_ANNOTATION_NAMES or core in _PYTHON_JS_KEYWORDS:
        return False, core, trailing
    # Numeric literals on NON-EXEMPT secret keys MUST be redacted!
    if _NUMERIC_LITERAL_RE.match(core):
        return True, REDACTED_TOKEN, trailing
    # Tightened call exemption: only on `=` (not YAML/TOML `:`), valid ident/dotted callee,
    # and never for getenv / os.getenv with non-literal argument.
    if sep == "=" and _CALL_EXPR_RE.match(core):
        callee = core.split("(", 1)[0]
        if callee.lower() not in {"getenv", "os.getenv"} and _IDENT_DOTTED_RE.match(callee):
            return False, core, trailing
    # Unquoted hyphenated keys (e.g., aws-secret-access-key: val) are YAML/header syntax,
    # never Python types. Quoted dict keys (e.g., {"x-api-key": api_key}) still honor code refs.
    if (
        is_code_file
        and (quoted_key or "-" not in normalized_key)
        and _is_code_reference_or_type(core, sep=sep)
    ):
        return False, core, trailing
    return True, REDACTED_TOKEN, trailing


def _redact_secret_assign_match(match: re.Match[str], *, is_code_file: bool) -> str:
    """Callback shared with contains_unredacted_credential semantics for _SECRET_LITERAL_ASSIGN."""
    should, replacement, trailing = _should_redact_secret_assignment(
        match.group("key"),
        match.group("value"),
        sep=match.group("sep"),
        quoted_key=bool(match.group("quote_k")),
        is_code_file=is_code_file,
        on_control_flow_header=_is_on_control_flow_header(match),
    )
    if not should:
        return match.group(0)
    return f"{match.group('prefix')}{replacement}{trailing}"


def _env_fallback_is_secret(match: re.Match[str]) -> bool:
    env_name = (
        match.group("env_name_call")
        or match.group("env_name_or")
        or match.group("env_name_idx")
        or match.group("env_name_js_ob")
        or match.group("env_name_js_b")
        or match.group("env_name_js_opt")
        or match.group("env_name_js")
        or ""
    )
    if env_name.strip().lower() in EXEMPT_KEY_NAMES or env_name.strip().upper() == "PWD":
        return False
    if _SECRET_ENV_NAME_RE.search(env_name):
        return True
    line_start = match.string.rfind("\n", 0, match.start()) + 1
    before = match.string[line_start : match.start()]
    lhs_match = re.search(rf"({_SECRET_KEY_NAME})[ \t]*[:=][ \t]*$", before, re.IGNORECASE)
    if lhs_match and lhs_match.group(1).lower() not in EXEMPT_KEY_NAMES:
        return True
    return False


def _redact_env_fallback_match(match: re.Match[str]) -> str:
    if not _env_fallback_is_secret(match):
        return match.group(0)
    str_parts = _parse_string_literal(match.group("value"))
    if str_parts is None:
        return match.group(0)
    str_prefix, quote, inner = str_parts
    if not _is_literal_string_secret(str_prefix, quote, inner):
        return match.group(0)
    return f"{match.group('prefix')}{_redact_string_inner(str_prefix, quote, inner)}"


def _json_scalar_redaction(key: str, value: object) -> tuple[bool, object]:
    """Return (should_redact, replacement) for a JSON scalar under a non-exempt secret key."""
    if not _SECRET_KEY_FULL_RE.match(key) or key.lower() in EXEMPT_KEY_NAMES:
        return False, value
    if isinstance(value, str):
        if not value or value == REDACTED_TOKEN or _INTERPOLATION_ONLY_RE.match(value):
            return False, value
        m_def = _INTERPOLATION_WITH_DEFAULT_RE.match(value)
        if m_def:
            if m_def.group("default") == REDACTED_TOKEN:
                return False, value
            return True, f"{m_def.group('head')}{REDACTED_TOKEN}{m_def.group('tail')}"
        if _STRICT_ENV_REF_RE.match(value) or _BARE_BOOL_OR_NULL_RE.match(value):
            return False, value
        return True, REDACTED_TOKEN
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return True, REDACTED_TOKEN
    return False, value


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
    field_names = frozenset({name.casefold() for name in names} | _STANDARD_HEADER_KEYS)
    return sorted_secrets, field_names


def contains_credential_pattern(text: str, *, file_path: str | None = None) -> bool:
    """Return True if text contains any credential/secret pattern (used to reject patches)."""
    if any(pattern.search(text) is not None for pattern in _CREDENTIAL_DETECTION_PATTERNS):
        return True
    if _BEARER.search(text) is not None:
        return True
    code_file = _is_code_file(file_path)
    for match in _ENV_FALLBACK_RE.finditer(text):
        if _env_fallback_is_secret(match):
            parts = _parse_string_literal(match.group("value"))
            if parts and _is_literal_string_secret(*parts):
                return True
    for match in _ASSIGNMENT.finditer(text):
        should, _, _ = _should_redact_header_assignment(
            match.group("value"),
            scheme_present=bool(match.group("scheme")),
            is_code_file=code_file,
        )
        if should:
            return True
    for match in _SECRET_LITERAL_ASSIGN.finditer(text):
        should, _, _ = _should_redact_secret_assignment(
            match.group("key"),
            match.group("value"),
            sep=match.group("sep"),
            quoted_key=bool(match.group("quote_k")),
            is_code_file=code_file,
            on_control_flow_header=_is_on_control_flow_header(match),
        )
        if should:
            return True
    return False


def contains_unredacted_credential(
    text: str,
    extra_secrets: Sequence[str] = (),
    *,
    file_path: str | None = None,
) -> bool:
    """Recheck redacted output without treating bare header names or exempt keys as secrets."""
    if any(secret and secret in text for secret in extra_secrets):
        return True
    if any(pattern.search(text) for pattern in (_PEM_HEADER, _KNOWN_TOKEN_PREFIX, _BEARER)):
        return True
    code_file = _is_code_file(file_path)
    for match in _ENV_FALLBACK_RE.finditer(text):
        if _env_fallback_is_secret(match):
            parts = _parse_string_literal(match.group("value"))
            if parts and _is_literal_string_secret(*parts):
                return True
    for match in _ASSIGNMENT.finditer(text):
        should, _, _ = _should_redact_header_assignment(
            match.group("value"),
            scheme_present=bool(match.group("scheme")),
            is_code_file=code_file,
        )
        if should:
            return True
    for match in _SECRET_LITERAL_ASSIGN.finditer(text):
        should, _, _ = _should_redact_secret_assignment(
            match.group("key"),
            match.group("value"),
            sep=match.group("sep"),
            quoted_key=bool(match.group("quote_k")),
            is_code_file=code_file,
            on_control_flow_header=_is_on_control_flow_header(match),
        )
        if should:
            return True
    return False


class Redactor:
    """Fail-Closed unified redactor protecting configured secrets regardless of length."""

    def __init__(self, endpoints: Iterable[Endpoint], *, extra_secrets: Sequence[str] = ()):
        self._secrets, self._fields = extract_endpoint_secrets(
            endpoints, extra_secrets=extra_secrets
        )
        custom_fields = sorted(self._fields - _STANDARD_HEADER_KEYS)
        self._custom_labels: re.Pattern[str] | None = (
            re.compile(
                r"(?<!\w)(?:" + "|".join(map(re.escape, custom_fields)) + r")(?=[ \t]*[:=])",
                re.IGNORECASE,
            )
            if custom_fields
            else None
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

    def _record_diff(self, orig: str, out: str, *, file_path: str | None) -> None:
        if out == orig:
            return
        orig_lines = orig.splitlines()
        new_lines = out.splitlines()
        diff = sum(1 for a, b in zip(orig_lines, new_lines, strict=False) if a != b) + abs(
            len(orig_lines) - len(new_lines)
        )
        self._redacted_lines_count += max(1, diff)
        if file_path is not None:
            self._redacted_files.add(file_path)

    def text(
        self,
        value: str,
        *,
        file_path: str | None = None,
        track_stats: bool = True,
    ) -> str:
        try:
            code_file = _is_code_file(file_path)
            out = value
            out = _PEM_BLOCK.sub(REDACTED_TOKEN, out)
            out = _PEM_HEADER.sub(REDACTED_TOKEN, out)
            out = _KNOWN_TOKEN_PREFIX.sub(REDACTED_TOKEN, out)
            out = _ENV_FALLBACK_RE.sub(_redact_env_fallback_match, out)
            out = _ASSIGNMENT.sub(
                lambda m: _redact_assignment_match(m, is_code_file=code_file),
                out,
            )
            out = _SECRET_LITERAL_ASSIGN.sub(
                lambda m: _redact_secret_assign_match(m, is_code_file=code_file),
                out,
            )
            out = _BEARER.sub(rf"\g<scheme>{REDACTED_TOKEN}", out)
            # Configured endpoint credentials & explicit extra_secrets: global replacement
            # AFTER structured assignment matchers so `Authorization: Bearer <secret>` collapses
            # cleanly in non-code logs/reports without leaving header prefixes behind.
            for secret in self._secrets:
                out = out.replace(secret, REDACTED_TOKEN)
            if not code_file:
                out = _BARE_X_API_KEY.sub(REDACTED_TOKEN, out)
            if self._custom_labels is not None:
                out = self._custom_labels.sub(REDACTED_TOKEN, out)
            if track_stats:
                self._record_diff(value, out, file_path=file_path)
            return out
        except RedactionError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RedactionError(f"Redaction failed: {type(exc).__name__}") from None

    def _clean(
        self,
        value: object,
        *,
        file_path: str | None = None,
        track_stats: bool = True,
        secret_list_key: str | None = None,
        allow_payload_file_path: bool = False,
    ) -> object:
        if isinstance(value, str):
            return self.text(value, file_path=file_path, track_stats=track_stats)
        if isinstance(value, list):
            if secret_list_key is not None:
                out_list: list[object] = []
                for item in value:
                    should, repl = _json_scalar_redaction(secret_list_key, item)
                    if should:
                        out_list.append(repl)
                        if track_stats:
                            self._redacted_lines_count += 1
                            if file_path is not None:
                                self._redacted_files.add(file_path)
                    else:
                        out_list.append(
                            self._clean(
                                item,
                                file_path=file_path,
                                track_stats=track_stats,
                                allow_payload_file_path=allow_payload_file_path,
                            )
                        )
                return out_list
            return [
                self._clean(
                    item,
                    file_path=file_path,
                    track_stats=track_stats,
                    allow_payload_file_path=allow_payload_file_path,
                )
                for item in value
            ]
        if isinstance(value, dict):
            if allow_payload_file_path and "file_path" in value:
                next_fp = _validated_code_file_path(value["file_path"])
            elif allow_payload_file_path and "path" in value:
                next_fp = _validated_code_file_path(value["path"])
            else:
                next_fp = file_path
            cleaned: dict[str, object] = {}
            for k, v in value.items():
                key_str = str(k)
                if key_str.casefold() in self._fields:
                    continue
                clean_key = self.text(key_str, file_path=file_path, track_stats=track_stats)
                should, repl = _json_scalar_redaction(key_str, v)
                if should:
                    cleaned[clean_key] = repl
                    if track_stats:
                        self._redacted_lines_count += 1
                        if next_fp is not None:
                            self._redacted_files.add(next_fp)
                elif (
                    isinstance(v, list)
                    and _SECRET_KEY_FULL_RE.match(key_str)
                    and (key_str.lower() not in EXEMPT_KEY_NAMES)
                ):
                    cleaned[clean_key] = self._clean(
                        v,
                        file_path=next_fp,
                        track_stats=track_stats,
                        secret_list_key=key_str,
                        allow_payload_file_path=allow_payload_file_path,
                    )
                else:
                    child_fp = next_fp if key_str in {"content", "snippet", "code"} else file_path
                    if isinstance(v, (dict, list)):
                        child_fp = next_fp
                    cleaned[clean_key] = self._clean(
                        v,
                        file_path=child_fp,
                        track_stats=track_stats,
                        allow_payload_file_path=allow_payload_file_path,
                    )
            return cleaned
        return value

    def json_text(
        self,
        value: str,
        *,
        file_path: str | None = None,
        track_stats: bool = True,
        allow_payload_file_path: bool = False,
    ) -> str:
        # Decode escapes before looking for secrets, and preserve JSON quoting.
        try:
            decoded = json.loads(value)
        except (ValueError, RecursionError):
            return self.text(value, file_path=file_path, track_stats=track_stats)
        clean = self._clean(
            decoded,
            file_path=file_path,
            track_stats=track_stats,
            allow_payload_file_path=allow_payload_file_path,
        )
        if clean == decoded:
            return value
        return json.dumps(clean, ensure_ascii=False, separators=(",", ":"))


_DEFAULT_REDACTOR = Redactor(())


def redact_log_text(text: str, *, extra_secrets: Sequence[str] = ()) -> str:
    """Unified log/diagnostic text redaction entry point."""
    if not extra_secrets:
        return _DEFAULT_REDACTOR.text(text)
    return Redactor((), extra_secrets=extra_secrets).text(text)
