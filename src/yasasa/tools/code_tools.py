"""Deterministic pure-Python read-only code investigation tools & OpenAI tools dispatcher."""

from __future__ import annotations

import ast
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..jsts_lexer import (
    find_jsts_symbol_definitions,
    is_jsts_path,
    resolve_jsts_import_candidates,
)
from ..models import ToolTraceStep
from ..security import REDACTED_TOKEN
from .runtime_memory import Domain, ReadProbe
from .sandbox import (
    MAX_TOOL_OUTPUT_CHARS,
    SandboxAccessError,
    StagingFileSandbox,
    normalize_relative_posix,
)

MAX_READ_LINES = 120
MAX_REFERENCE_HITS = 20
MAX_SEARCH_HITS = 20
MAX_SEARCH_QUERY_LEN = 128
MIN_SEARCH_QUERY_LEN = 2
MAX_SEARCH_SNIPPET_CHARS = 200
MAX_LIST_FILES = 50
MAX_AST_DEPTH = 64
MAX_AST_NODES = 10_000
MAX_SYMBOL_LEN = 128
MAX_TOOL_CALLS_PER_TURN = 8
_OUTLINE_LINE_THRESHOLD = 40
_OUTLINE_CHAR_THRESHOLD = 1_800
_MAX_OUTLINE_METHODS = 25
_MAX_OUTLINE_ARGS_CHARS = 80
_VALID_SYMBOL_MODES: frozenset[str] = frozenset({"auto", "outline", "body"})
_LINE_PREFIX_RE = re.compile(r"^L(\d+):")

_SYMBOL_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_.$]*$")
_READONLY_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read_file_lines",
        "read_symbol_definition",
        "find_references",
        "list_repo_files",
        "search_code",
    }
)


def _validate_literal_query(raw: object) -> str:
    if not isinstance(raw, str):
        raise SandboxAccessError("INVALID_ARGUMENT", "query must be a string")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise SandboxAccessError(
            "INVALID_ARGUMENT", "query must be a single-line string without NUL bytes"
        )
    cleaned = raw.strip()
    if len(cleaned) < MIN_SEARCH_QUERY_LEN or len(cleaned) > MAX_SEARCH_QUERY_LEN:
        raise SandboxAccessError(
            "INVALID_ARGUMENT",
            f"query length must be between {MIN_SEARCH_QUERY_LEN} and {MAX_SEARCH_QUERY_LEN}",
        )
    return cleaned


def _validate_glob_pattern(raw: object) -> str:
    if raw is None:
        return "*"
    if not isinstance(raw, str):
        raise SandboxAccessError("INVALID_ARGUMENT", "path_glob must be a string or null")
    cleaned = raw.strip() or "*"
    if (
        "\x00" in cleaned
        or "\\" in cleaned
        or cleaned.startswith("/")
        or ".." in cleaned.split("/")
    ):
        raise SandboxAccessError("DENIED_POLICY", "Invalid or escaping path_glob rejected")
    return cleaned


def _validate_symbol(raw: object) -> str:
    if not isinstance(raw, str):
        raise SandboxAccessError("INVALID_ARGUMENT", "symbol must be a string")
    sym = raw.strip()
    if not sym or len(sym) > MAX_SYMBOL_LEN or not _SYMBOL_RE.fullmatch(sym):
        raise SandboxAccessError(
            "INVALID_ARGUMENT",
            "symbol must be a valid identifier or dotted name (<= 128 chars)",
        )
    return sym


def _validate_symbol_mode(raw: object) -> str:
    if not isinstance(raw, str) or raw not in _VALID_SYMBOL_MODES:
        raise SandboxAccessError(
            "INVALID_ARGUMENT",
            "mode must be one of 'auto', 'outline', or 'body'",
        )
    return raw


def _truncate_redacted_snippet(text: str, max_len: int) -> str:
    """Truncate already-redacted text without slicing inside a [REDACTED] token."""
    if len(text) <= max_len:
        return text
    suffix = "..."
    budget = max(0, max_len - len(suffix))
    cut = text[:budget].rstrip()
    idx = cut.rfind("[")
    if idx != -1:
        tail = cut[idx:]
        if (
            len(tail) < len(REDACTED_TOKEN)
            and REDACTED_TOKEN.startswith(tail)
            and text[idx : idx + len(REDACTED_TOKEN)] == REDACTED_TOKEN
        ):
            # Keep the complete [REDACTED] marker so callers never lose redaction signal.
            end = idx + len(REDACTED_TOKEN)
            return text[:end] + suffix
    return cut + suffix


def _format_method_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    redact: Callable[[str], str],
) -> str:
    prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
    try:
        args_str = ast.unparse(node.args)
    except Exception:  # noqa: BLE001
        args_str = "..."
    redacted_args = redact(args_str)
    redacted_args = _truncate_redacted_snippet(redacted_args, _MAX_OUTLINE_ARGS_CHARS)
    return f"{prefix}{redact(node.name)}({redacted_args})"


def _render_class_outline(
    node: ast.ClassDef,
    lines: list[str],
    s_ln: int,
    e_ln: int,
    *,
    redact: Callable[[str], str],
) -> tuple[str, int]:
    """Render redacted class header + optional 1-line docstring + up to 25 method ranges."""
    header_ln = max(1, min(node.lineno, len(lines)))
    header_line = f"L{header_ln:04d}: {redact(lines[header_ln - 1])}"
    out_lines: list[str] = [header_line]
    doc = ast.get_docstring(node, clean=True)
    if doc:
        first_doc = next((ln.strip() for ln in doc.splitlines() if ln.strip()), "")
        if first_doc:
            redacted_doc = _truncate_redacted_snippet(redact(first_doc), 120)
            out_lines.append(f'  """{redacted_doc}"""')
    methods: list[ast.FunctionDef | ast.AsyncFunctionDef] = [
        stmt for stmt in node.body if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    methods.sort(key=lambda m: m.lineno)
    shown = methods[:_MAX_OUTLINE_METHODS]
    omitted = max(0, len(methods) - len(shown))
    for method in shown:
        m_start, m_end = _node_span(method)
        out_lines.append(
            f"- L{m_start}-L{m_end}: {_format_method_signature(method, redact=redact)}"
        )
    if omitted:
        out_lines.append(
            f"... ({omitted} more method(s) omitted; use read_file_lines or "
            f'read_symbol_definition(symbol="{redact(node.name)}.<method>"))'
        )
    elif not methods:
        out_lines.append(f"(class lines L{s_ln}-L{e_ln} contain no direct method definitions)")
    return "\n".join(out_lines), omitted


def _validate_int(raw: object, name: str, *, minimum: int = 1, maximum: int | None = None) -> int:
    if type(raw) is not int:
        raise SandboxAccessError("INVALID_ARGUMENT", f"{name} must be an integer")
    if raw < minimum or (maximum is not None and raw > maximum):
        raise SandboxAccessError("INVALID_ARGUMENT", f"{name} out of allowed range")
    return raw


def _format_numbered(lines: list[str], start_line: int, end_line: int) -> str:
    out = [f"L{ln:04d}: {lines[ln - 1]}" for ln in range(start_line, end_line + 1)]
    return "\n".join(out)


def _iter_ast_nodes(tree: ast.AST, *, deadline: float) -> list[ast.AST]:
    """Explicit-stack iterative AST walk bounded by depth, node count, and cooperative deadline."""
    nodes: list[ast.AST] = []
    stack: list[tuple[ast.AST, int]] = [(tree, 0)]
    while stack:
        StagingFileSandbox.check_deadline(deadline)
        node, depth = stack.pop()
        if depth > MAX_AST_DEPTH:
            raise SandboxAccessError("AST_LIMIT_EXCEEDED", "AST depth limit exceeded")
        nodes.append(node)
        if len(nodes) > MAX_AST_NODES:
            raise SandboxAccessError("AST_LIMIT_EXCEEDED", "AST node count limit exceeded")
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            stack.append((child, depth + 1))
    return nodes


def _parse_ast_safe(source: str, filename: str) -> ast.Module | None:
    try:
        return ast.parse(source, filename=filename)
    except (SyntaxError, RecursionError, ValueError):
        return None


def _node_span(node: ast.AST) -> tuple[int, int]:
    start = getattr(node, "lineno", 1)
    decs = getattr(node, "decorator_list", None)
    if isinstance(decs, list) and decs:
        start = min(start, *(getattr(d, "lineno", start) for d in decs))
    end = getattr(node, "end_lineno", None) or start
    return max(1, int(start)), max(int(start), int(end))


def _find_qualified_definitions_in_module(
    tree: ast.Module,
    owner: str,
    member: str,
    *,
    deadline: float,
) -> list[tuple[str, int, int, ast.AST]]:
    """Find exact `Class.method` / nested class definitions under ClassDef(owner)."""
    hits: list[tuple[str, int, int, ast.AST]] = []
    seen: set[tuple[int, int]] = set()
    for node in _iter_ast_nodes(tree, deadline=deadline):
        if isinstance(node, ast.ClassDef) and node.name == owner:
            for stmt in node.body:
                StagingFileSandbox.check_deadline(deadline)
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if stmt.name == member:
                        span = _node_span(stmt)
                        if span not in seen:
                            seen.add(span)
                            hits.append((f"{owner}.{member}", span[0], span[1], stmt))
    return hits


def _find_definitions_in_module(
    tree: ast.Module,
    target_names: set[str],
    *,
    deadline: float,
    qualified_pair: tuple[str, str] | None = None,
) -> list[tuple[str, int, int, ast.AST | None]]:
    """Find qualified Class.member first, else FunctionDef/ClassDef/top-level Assign hits."""
    if qualified_pair is not None:
        owner, member = qualified_pair
        qualified_hits = _find_qualified_definitions_in_module(
            tree, owner, member, deadline=deadline
        )
        if qualified_hits:
            return [(name, s, e, node) for name, s, e, node in qualified_hits]

    hits: list[tuple[str, int, int, ast.AST | None]] = []
    seen: set[tuple[int, int]] = set()

    # Check top-level assignments first (constants / allowlists like ALLOWED_HOSTS = {...})
    for stmt in tree.body:
        StagingFileSandbox.check_deadline(deadline)
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id in target_names:
                    span = _node_span(stmt)
                    if span not in seen:
                        seen.add(span)
                        hits.append((tgt.id, span[0], span[1], stmt))
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id in target_names:
                span = _node_span(stmt)
                if span not in seen:
                    seen.add(span)
                    hits.append((stmt.target.id, span[0], span[1], stmt))

    # Iterative walk for functions, async functions, and classes
    for node in _iter_ast_nodes(tree, deadline=deadline):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in target_names:
                span = _node_span(node)
                if span not in seen:
                    seen.add(span)
                    hits.append((node.name, span[0], span[1], node))
    return hits


def _resolve_import_candidates(
    tree: ast.Module,
    symbol: str,
    origin_rel_path: str,
    accessible_files: frozenset[str],
) -> list[tuple[str, str]]:
    """Resolve `import` / `from ... import ...` in origin_rel_path to (rel_file, target_name)."""
    parts = symbol.split(".")
    head = parts[0]
    tail = parts[-1]
    origin_dir_parts = origin_rel_path.split("/")[:-1]

    candidates: list[tuple[str, str]] = []

    def _module_to_files(mod_name: str, level: int) -> list[str]:
        base: list[str] = []
        if level > 0:
            up = level - 1
            if up <= len(origin_dir_parts):
                base = origin_dir_parts[: len(origin_dir_parts) - up]
        mod_parts = [p for p in mod_name.split(".") if p] if mod_name else []
        rel_variants: list[list[str]] = []
        if base:
            rel_variants.append([*base, *mod_parts])
        if mod_parts:
            rel_variants.append(mod_parts)
            # Also handle common src/ or app/ sibling module imports when scanned from repo root
            if origin_dir_parts:
                rel_variants.append([*origin_dir_parts, *mod_parts])

        found: list[str] = []
        for variant in rel_variants:
            if not variant:
                continue
            joined = "/".join(variant)
            for cand in (f"{joined}.py", f"{joined}/__init__.py"):
                if cand in accessible_files and cand not in found:
                    found.append(cand)
        return found

    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                local_name = alias.asname or alias.name
                if local_name in {symbol, head}:
                    target_sym = alias.name if local_name == symbol else tail
                    for fpath in _module_to_files(stmt.module or "", stmt.level):
                        item = (fpath, target_sym)
                        if item not in candidates:
                            candidates.append(item)
                    # Also handle `from pkg import submod` where submod is a .py file
                    submod_name = f"{stmt.module}.{alias.name}" if stmt.module else alias.name
                    for fpath in _module_to_files(submod_name, stmt.level):
                        item = (fpath, tail)
                        if item not in candidates:
                            candidates.append(item)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local_name = alias.asname or alias.name
                if local_name == head or alias.name == head:
                    for fpath in _module_to_files(alias.name, 0):
                        item = (fpath, tail)
                        if item not in candidates:
                            candidates.append(item)
    return candidates


def get_openai_tool_schemas(
    *,
    include_readonly: bool = True,
    include_locator: bool = False,
    include_submit: bool = True,
) -> list[dict[str, Any]]:
    """Return standard OpenAI Chat Completions `tools` definitions."""
    readonly_tools: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "read_file_lines",
                "description": (
                    "Read a 1-based inclusive line range (max 120 lines) from an authorized "
                    "Python or JS/TS file inside the staging directory. Returned lines carry "
                    "L0001: prefixes for reading only; omit prefixes in citations."
                ),
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "Relative POSIX path of the authorized source file.",
                        },
                        "start_line": {"type": "integer", "minimum": 1},
                        "end_line": {"type": "integer", "minimum": 1},
                    },
                    "required": ["file_path", "start_line", "end_line"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "read_symbol_definition",
                "description": (
                    "Look up a Python or JS/TS function, class, or module-level constant "
                    "definition using static analysis (resolving local imports when file_path "
                    "is provided). Prefers exact Class.method matches and returns an outline "
                    "for large Python classes by default."
                ),
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "symbol": {
                            "type": "string",
                            "description": "Valid identifier or dotted symbol name.",
                        },
                        "file_path": {
                            "type": ["string", "null"],
                            "description": "Optional relative POSIX path where the symbol is used.",
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["auto", "outline", "body"],
                            "description": (
                                "View mode: 'auto' (default, outlines large Python classes), "
                                "'outline', or 'body'."
                            ),
                        },
                    },
                    "required": ["symbol"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "find_references",
                "description": (
                    "Find up to 20 deterministic word-boundary references to a valid identifier "
                    "across authorized Python or JS/TS repository files."
                ),
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "symbol": {"type": "string"},
                        "subdir": {"type": ["string", "null"]},
                        "max_hits": {"type": "integer", "minimum": 1, "maximum": 20},
                    },
                    "required": ["symbol"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "list_repo_files",
                "description": (
                    "List up to 50 authorized source file paths in sorted order inside the staging "
                    "directory."
                ),
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "subdir": {"type": ["string", "null"]},
                        "pattern": {"type": ["string", "null"]},
                        "max_files": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "search_code",
                "description": (
                    "Search authorized Python or JS/TS files using exact literal substring "
                    "matching (no regex) for routes, decorators, call snippets, or config keys. "
                    "Returns up to 20 sorted matches with relative path and 1-based line numbers."
                ),
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "query": {
                            "type": "string",
                            "minLength": 2,
                            "maxLength": 128,
                            "description": "Single-line literal substring to search for.",
                        },
                        "path_glob": {
                            "type": ["string", "null"],
                            "description": "Optional relative glob filter (default '*').",
                        },
                        "case_sensitive": {
                            "type": "boolean",
                            "description": "Whether substring matching is case-sensitive.",
                        },
                        "max_hits": {"type": "integer", "minimum": 1, "maximum": 20},
                    },
                    "required": ["query"],
                },
            },
        },
    ]

    if include_readonly and include_locator:
        readonly_tools.append(
            {
                "type": "function",
                "function": {
                    "name": "locate_code_context",
                    "description": (
                        "Delegate a broad cross-file semantic code lookup (e.g., finding auth "
                        "middleware, sanitizers, or entrypoints) to a bounded fast-tier locator "
                        "sub-agent. Returned snippets are re-sliced from ground-truth files by the "
                        "kernel with L0001: prefixes for reading only (omit prefixes in citations)."
                    ),
                    "parameters": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "question": {
                                "type": "string",
                                "minLength": 3,
                                "maxLength": 500,
                                "description": "Specific code location question to answer.",
                            },
                            "seed_paths": {
                                "type": ["array", "null"],
                                "items": {"type": "string"},
                                "maxItems": 8,
                                "description": "Optional authorized relative paths to start from.",
                            },
                            "max_snippets": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 4,
                            },
                        },
                        "required": ["question"],
                    },
                },
            }
        )

    out: list[dict[str, Any]] = list(readonly_tools) if include_readonly else []
    if include_submit:
        from ..pipeline.schemas import CriticResponse

        submit_schema = CriticResponse.model_json_schema()
        out.append(
            {
                "type": "function",
                "function": {
                    "name": "submit_verdict",
                    "description": (
                        "Submit the final falsification-first static security verdict with "
                        "source-anchored evidence citations, 2-minute checklist, and defensive "
                        "remediation suggestion."
                    ),
                    "parameters": submit_schema,
                },
            }
        )
    return out


@dataclass(frozen=True, slots=True)
class ToolDispatchOutcome:
    tool_call_id: str
    tool_name: str
    observation_json: str
    trace_step: ToolTraceStep
    reasons: tuple[str, ...] = ()


class TurnProtocolError(ValueError):
    """Raised when a model turn violates bounded tool-calling protocol constraints."""


def _fit_string(text: str, limit: int, measure: Callable[[str], int]) -> str:
    """Find the longest complete Unicode prefix that fits after JSON escaping."""
    if measure(text) <= limit:
        return text
    lo, hi = 0, min(limit, len(text))
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if measure(text[:mid]) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo]


def _escaped_length(text: str) -> int:
    return len(json.dumps(text, ensure_ascii=False)) - 2


class ToolDispatcher:
    """Executes bounded read-only tools with deduplication, redaction, and metadata-only tracing."""

    def __init__(
        self,
        sandbox: StagingFileSandbox,
        *,
        redact_text: Callable[[str], str] | None = None,
        redact_file_text: Callable[[str, str], str] | None = None,
        deduplicate: bool = True,
    ) -> None:
        self.sandbox = sandbox
        self._redact = redact_text or (lambda text: text)
        self._redact_file = redact_file_text
        self._deduplicate = deduplicate
        self._seen_calls: set[tuple[str, str]] = set()
        self.empty_result_counts: dict[str, int] = {}
        self.redacted_files: set[str] = set()

    @staticmethod
    def validate_turn_calls(raw_calls: Sequence[Mapping[str, Any]]) -> list[tuple[str, str, dict]]:
        """Atomically validate a model turn's tool_calls before executing any tool."""
        if not raw_calls:
            return []
        if len(raw_calls) > MAX_TOOL_CALLS_PER_TURN:
            raise TurnProtocolError(
                f"Turn requested {len(raw_calls)} tool calls (max {MAX_TOOL_CALLS_PER_TURN})"
            )

        parsed: list[tuple[str, str, dict[str, Any]]] = []
        seen_ids: set[str] = set()
        has_submit = False
        has_readonly = False

        for item in raw_calls:
            call_id = item.get("id")
            if not isinstance(call_id, str) or not call_id.strip():
                raise TurnProtocolError("Tool call missing valid string id")
            if call_id in seen_ids:
                raise TurnProtocolError(f"Duplicate tool_call_id in turn: {call_id}")
            seen_ids.add(call_id)

            fn = item.get("function")
            if not isinstance(fn, Mapping):
                raise TurnProtocolError("Tool call missing function object")
            name = fn.get("name")
            if not isinstance(name, str) or name not in (*_READONLY_TOOL_NAMES, "submit_verdict"):
                raise TurnProtocolError(f"Unknown or forbidden tool name: {name!r}")

            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, Mapping):
                args_dict = dict(raw_args)
            elif isinstance(raw_args, str):
                try:
                    loaded = json.loads(raw_args or "{}")
                except json.JSONDecodeError as exc:
                    raise TurnProtocolError(f"Malformed JSON tool arguments: {exc}") from None
                if not isinstance(loaded, dict):
                    raise TurnProtocolError("Tool arguments JSON must decode to an object")
                args_dict = loaded
            else:
                raise TurnProtocolError("Tool arguments must be a JSON string or object")

            if name == "submit_verdict":
                has_submit = True
            else:
                has_readonly = True
            parsed.append((call_id, name, args_dict))

        if has_submit and (has_readonly or len(parsed) > 1):
            raise TurnProtocolError("submit_verdict cannot be mixed with other tool calls")
        return parsed

    def _safe_trace_path(self, raw_path: object) -> str | None:
        if not isinstance(raw_path, str):
            return None
        try:
            norm = self.sandbox.normalize_allowed_path(raw_path)
            return self._redact(norm)[:260]
        except SandboxAccessError:
            return None

    def _safe_trace_symbol(self, raw_symbol: object) -> str | None:
        if not isinstance(raw_symbol, str):
            return None
        try:
            sym = _validate_symbol(raw_symbol)
            return self._redact(sym)[:128]
        except SandboxAccessError:
            return None

    def _redact_line(self, text: str, rel_path: str) -> str:
        cleaned = (
            self._redact_file(text, rel_path)
            if self._redact_file is not None
            else self._redact(text)
        )
        if cleaned != text:
            self.redacted_files.add(rel_path)
        return cleaned

    def _encode(
        self, payload: dict[str, Any], reasons: list[str], *, source_file: str | None = None
    ) -> str:
        def clean(value: Any, active_file: str | None = None) -> Any:
            if isinstance(value, dict):
                raw_fp = value.get("file_path")
                next_file = raw_fp if isinstance(raw_fp, str) and raw_fp else active_file
                return {
                    k: clean(v, next_file) if k != "status_code" else v for k, v in value.items()
                }
            if isinstance(value, list):
                return [clean(item, active_file) for item in value]
            if isinstance(value, str):
                cleaned = (
                    self._redact_file(value, active_file)
                    if self._redact_file is not None and active_file
                    else self._redact(value)
                )
                if cleaned != value and active_file:
                    self.redacted_files.add(active_file)
                return cleaned
            return value

        payload = clean(payload, source_file)
        limit = min(MAX_TOOL_OUTPUT_CHARS, self.sandbox.max_output_chars)
        # Reserve no arbitrary envelope allowance. Measure the complete JSON after every change.
        remaining = limit
        original_contents: dict[int, str] = {}
        for item in [payload, *payload.get("definitions", [])]:
            if "content" in item:
                text = item["content"]
                original_contents[id(item)] = text
                item["content"] = _fit_string(text, remaining, _escaped_length)
                if item["content"] != text:
                    item["truncated"] = True
                    reasons.append("CHAR_LIMIT")
                    self._fill_truncation_hint(item, text)
                remaining -= _escaped_length(item["content"])

        def encode() -> str:
            if reasons:
                payload["truncated"] = True
                if payload["ok"]:
                    payload["status_code"] = "TRUNCATED"
            return json.dumps(payload, ensure_ascii=False)

        encoded = encode()
        if len(encoded) <= limit:
            return encoded
        reasons.append("ENVELOPE_LIMIT")
        for item in [*reversed(payload.get("definitions", [])), payload]:
            if "content" in item:
                item["truncated"] = True
                orig_text = original_contents.get(id(item), item["content"])

                def measure(
                    value: str,
                    field: dict[str, Any] = item,
                    full_text: str = orig_text,
                ) -> int:
                    field["content"] = value
                    self._fill_truncation_hint(field, full_text)
                    return len(encode())

                item["content"] = _fit_string(item["content"], limit, measure)
                self._fill_truncation_hint(item, orig_text)
                encoded = encode()
                if len(encoded) <= limit:
                    return encoded
        for key in ("hits", "files", "definitions"):
            while payload.get(key):
                payload[key].pop()
                encoded = encode()
                if len(encoded) <= limit:
                    return encoded
        payload = {"ok": payload["ok"], "status_code": payload["status_code"]}
        return encode()

    def execute_readonly(
        self,
        *,
        step_index: int,
        tool_call_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        trust_domain: Domain | None = None,
    ) -> ToolDispatchOutcome:
        started = time.monotonic_ns()
        if tool_name not in _READONLY_TOOL_NAMES:
            raise TurnProtocolError(f"Tool '{tool_name}' is not a read-only investigation tool")

        canonical_args = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)
        dedup_key = (tool_name, canonical_args)
        safe_path = self._safe_trace_path(arguments.get("file_path") or arguments.get("subdir"))
        safe_sym = self._safe_trace_symbol(arguments.get("symbol"))

        if self._deduplicate and dedup_key in self._seen_calls:
            payload = {
                "ok": False,
                "status_code": "DUPLICATE_SUPPRESSED",
                "message": (
                    "Identical tool call was already executed in this investigation. "
                    "Reuse your prior observation or call submit_verdict."
                ),
                "truncated": False,
            }
            return ToolDispatchOutcome(
                tool_call_id=tool_call_id,
                tool_name=tool_name,
                observation_json=json.dumps(payload, ensure_ascii=False),
                trace_step=ToolTraceStep(
                    step_index=step_index,
                    tool_name=tool_name,  # type: ignore[arg-type]
                    target_path=safe_path,
                    symbol=safe_sym,
                    ok=False,
                    status_code="DUPLICATE_SUPPRESSED",
                    item_count=0,
                    truncated=False,
                    duplicate_suppressed=True,
                    elapsed_ms=0,
                ),
            )

        if self._deduplicate:
            self._seen_calls.add(dedup_key)
        deadline = self.sandbox.new_deadline()

        line_range: tuple[int, int] | None = None
        item_count = 0
        truncated = False
        ok = False
        status_code = "ERROR"
        reasons: list[str] = []
        probe = None

        try:
            if tool_name == "read_file_lines":
                payload, safe_path, line_range, item_count, truncated, probe = (
                    self._exec_read_lines(arguments, deadline=deadline, domain=trust_domain)
                )
            elif tool_name == "read_symbol_definition":
                payload, safe_path, safe_sym, item_count, truncated = self._exec_read_symbol(
                    arguments, deadline=deadline
                )
            elif tool_name == "find_references":
                payload, safe_sym, item_count, truncated = self._exec_find_references(
                    arguments, deadline=deadline
                )
            elif tool_name == "search_code":
                payload, item_count, truncated = self._exec_search_code(
                    arguments, deadline=deadline
                )
            else:
                payload, item_count, truncated = self._exec_list_files(arguments, deadline=deadline)
            ok = bool(payload.get("ok", False))
            status_code = str(payload.get("status_code", "OK" if ok else "NOT_FOUND"))
        except SandboxAccessError as exc:
            status_code = exc.status_code
            if status_code == "DENIED_POLICY":
                safe_path = None
            payload = {
                "ok": False,
                "status_code": status_code,
                "message": str(exc),
                "truncated": False,
            }

        reasons.extend(payload.pop("_reasons", []))
        if truncated and not reasons:
            reasons.append("LINE_LIMIT" if tool_name == "read_file_lines" else "ITEM_LIMIT")
        if item_count == 0 and status_code in {"OK", "TRUNCATED", "NOT_FOUND"}:
            self.empty_result_counts[tool_name] = self.empty_result_counts.get(tool_name, 0) + 1
        redacted_obs = self._encode(payload, reasons, source_file=safe_path)
        truncated = bool(reasons)
        if ok and truncated:
            status_code = "TRUNCATED"
        if ok and not truncated and tool_name == "read_file_lines" and safe_path and line_range:
            if probe:
                if (
                    probe.observation is not None
                    and probe.observation == redacted_obs.encode()
                    and self.sandbox.counter
                ):
                    self.sandbox.counter("observation_hits", 1)
                probe.commit(redacted_obs)
            memory = self.sandbox.memory
            if memory and memory.options.notes:
                memory.remember(
                    trust_domain, self.sandbox.sorted_files.index(safe_path), line_range, item_count
                )
        elapsed = (time.monotonic_ns() - started) // 1_000_000
        trace = ToolTraceStep(
            step_index=step_index,
            tool_name=tool_name,  # type: ignore[arg-type]
            target_path=self._safe_trace_path(safe_path),
            line_range=line_range,
            symbol=self._safe_trace_symbol(safe_sym),
            ok=ok,
            status_code=status_code,
            item_count=item_count,
            truncated=truncated,
            duplicate_suppressed=False,
            elapsed_ms=elapsed,
        )
        return ToolDispatchOutcome(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            observation_json=redacted_obs,
            trace_step=trace,
            reasons=tuple(dict.fromkeys(reasons)),
        )

    def _exec_read_lines(
        self, arguments: Mapping[str, Any], *, deadline: float, domain: Domain | None
    ) -> tuple[dict[str, Any], str, tuple[int, int], int, bool, ReadProbe | None]:
        raw_path = arguments.get("file_path")
        if not isinstance(raw_path, str):
            raise SandboxAccessError("INVALID_ARGUMENT", "file_path must be a string")
        start_line = _validate_int(arguments.get("start_line"), "start_line", minimum=1)
        end_line = _validate_int(arguments.get("end_line"), "end_line", minimum=1)
        if end_line < start_line:
            raise SandboxAccessError("INVALID_ARGUMENT", "end_line must be >= start_line")

        probe = self.sandbox.probe(domain, (start_line, end_line))
        if self.sandbox.max_scan_files < 1:
            raise SandboxAccessError("SCAN_BUDGET_EXCEEDED", "No remaining file quota")
        norm_path, text, _ = self.sandbox.read_text(
            raw_path,
            deadline=deadline,
            probe=probe,
            max_remaining_scan_bytes=self.sandbox.max_scan_bytes,
        )
        if probe and probe.observation is not None:
            previous = json.loads(probe.observation)
            last = previous["end_line"]
            return previous, norm_path, (start_line, last), last - start_line + 1, False, probe
        lines = text.splitlines()
        total_lines = len(lines)
        if total_lines == 0 or start_line > total_lines:
            return (
                {
                    "ok": False,
                    "status_code": "NOT_FOUND",
                    "file_path": norm_path,
                    "total_lines": total_lines,
                    "message": f"start_line {start_line} exceeds file length ({total_lines})",
                    "truncated": False,
                },
                norm_path,
                (start_line, end_line),
                0,
                False,
                probe,
            )

        truncated = False
        clamped_end = min(end_line, total_lines)
        if clamped_end - start_line + 1 > MAX_READ_LINES:
            clamped_end = start_line + MAX_READ_LINES - 1
            truncated = True

        rendered = _format_numbered(lines, start_line, clamped_end)
        payload = {
            "ok": True,
            "status_code": "TRUNCATED" if truncated else "OK",
            "file_path": norm_path,
            "start_line": start_line,
            "end_line": clamped_end,
            "total_lines": total_lines,
            "truncated": truncated,
            "content": rendered,
        }
        return (
            payload,
            norm_path,
            (start_line, clamped_end),
            (clamped_end - start_line + 1),
            truncated,
            probe,
        )

    @staticmethod
    def _fill_truncation_hint(item: dict[str, Any], orig_text: str | None = None) -> None:
        orig_end = item.get("original_end_line")
        fp = item.get("file_path")
        if type(orig_end) is not int or not isinstance(fp, str) or not fp:
            return
        content = item.get("content", "")
        if not isinstance(content, str):
            content = ""
        if item.get("view_mode") == "outline":
            start_ln = item.get("start_line")
            s_ln = start_ln if type(start_ln) is int and start_ln >= 1 else 1
            sym = item.get("symbol")
            end_ln = min(orig_end, s_ln + MAX_READ_LINES - 1)
            item["next_start_line"] = None
            if isinstance(sym, str) and sym:
                item["truncation_hint"] = (
                    f"read_symbol_definition(symbol='{sym}', file_path='{fp}', mode='outline') "
                    f"or read_file_lines(file_path='{fp}', start_line={s_ln}, end_line={end_ln})"
                )
            else:
                item["truncation_hint"] = (
                    f"read_file_lines(file_path='{fp}', start_line={s_ln}, end_line={end_ln})"
                )
            return
        last_seen: int | None = None
        for ln in reversed(content.splitlines()):
            m = _LINE_PREFIX_RE.match(ln)
            if m:
                last_seen = int(m.group(1))
                break
        if last_seen is None:
            start_ln = item.get("start_line")
            if type(start_ln) is int and 1 <= start_ln <= orig_end:
                item["next_start_line"] = start_ln
                item["truncation_hint"] = (
                    f"read_file_lines(file_path='{fp}', start_line={start_ln}, "
                    f"end_line={min(orig_end, start_ln + MAX_READ_LINES - 1)})"
                )
            return
        last_line_incomplete = (
            orig_text is not None
            and len(content) < len(orig_text)
            and not content.endswith("\n")
            and orig_text[len(content)] != "\n"
        )
        next_ln = last_seen if last_line_incomplete else last_seen + 1
        if next_ln <= orig_end:
            item["next_start_line"] = next_ln
            item["truncation_hint"] = (
                f"read_file_lines(file_path='{fp}', start_line={next_ln}, "
                f"end_line={min(orig_end, next_ln + MAX_READ_LINES - 1)})"
            )
            if type(item.get("end_line")) is int:
                item["end_line"] = min(orig_end, last_seen)
        else:
            item["next_start_line"] = None
            item["truncation_hint"] = None
            if type(item.get("end_line")) is int:
                item["end_line"] = min(orig_end, last_seen)

    def _exec_read_symbol(
        self, arguments: Mapping[str, Any], *, deadline: float
    ) -> tuple[dict[str, Any], str | None, str, int, bool]:
        symbol = _validate_symbol(arguments.get("symbol"))
        mode = _validate_symbol_mode(arguments.get("mode", "auto"))
        raw_file = arguments.get("file_path")
        leaf = symbol.rsplit(".", 1)[-1]
        qualified_pair: tuple[str, str] | None = None
        if "." in symbol:
            owner, member = symbol.rsplit(".", 1)
            owner_leaf = owner.rsplit(".", 1)[-1]
            if owner_leaf and member:
                qualified_pair = (owner_leaf, member)
        target_names = {symbol, leaf}

        definitions: list[dict[str, Any]] = []
        scanned_bytes = 0
        scanned_files = 0
        primary_path: str | None = None
        resource_limited = False
        file_cache: dict[str, tuple[str, int, list[str]]] = {}

        # In fallback leaf pass inside raw_file, avoid matching unrelated `def clone()` before
        # checking imported `Repo.clone` across files.
        def _find_defs_in_text(
            norm_path: str,
            text: str,
            names: set[str],
            *,
            qpair: tuple[str, str] | None = None,
            qonly: bool = False,
        ) -> list[tuple[str, int, int, ast.AST | None]]:
            if is_jsts_path(norm_path):
                if qonly:
                    return []
                StagingFileSandbox.check_deadline(deadline)
                return [
                    (def_name, s_ln, e_ln, None)
                    for def_name, s_ln, e_ln in find_jsts_symbol_definitions(text, names)
                ]
            if not norm_path.endswith(".py"):
                return []
            tree = _parse_ast_safe(text, norm_path)
            if tree is None:
                return []
            if qonly:
                if qpair is None:
                    return []
                return [
                    (name, s, e, node)
                    for name, s, e, node in _find_qualified_definitions_in_module(
                        tree, qpair[0], qpair[1], deadline=deadline
                    )
                ]
            return _find_definitions_in_module(tree, names, deadline=deadline, qualified_pair=qpair)

        def _build_def_item(
            norm: str,
            lines: list[str],
            def_name: str,
            s_ln: int,
            e_ln: int,
            node: ast.AST | None,
        ) -> dict[str, Any]:
            total_lines = max(1, e_ln - s_ln + 1)
            full_end = min(e_ln, len(lines))
            raw_char_len = sum(len(lines[i]) + 1 for i in range(max(0, s_ln - 1), full_end))
            use_outline = isinstance(node, ast.ClassDef) and (
                mode == "outline"
                or (
                    mode == "auto"
                    and (
                        total_lines > _OUTLINE_LINE_THRESHOLD
                        or raw_char_len > _OUTLINE_CHAR_THRESHOLD
                    )
                )
            )
            if use_outline and isinstance(node, ast.ClassDef):
                outline_text, omitted_methods = _render_class_outline(
                    node,
                    lines,
                    s_ln,
                    e_ln,
                    redact=lambda s: self._redact_line(s, norm),
                )
                item: dict[str, Any] = {
                    "file_path": norm,
                    "symbol": def_name,
                    "start_line": s_ln,
                    "end_line": e_ln,
                    "original_end_line": e_ln,
                    "total_lines": total_lines,
                    "next_start_line": None,
                    "truncation_hint": None,
                    "view_mode": "outline",
                    "truncated": False,
                    "content": outline_text,
                }
                if omitted_methods:
                    item["omitted_methods"] = omitted_methods
                return item

            clamped_end = min(e_ln, s_ln + MAX_READ_LINES - 1, len(lines))
            is_truncated = clamped_end < e_ln
            next_start_line = clamped_end + 1 if is_truncated else None
            hint = (
                f"read_file_lines(file_path='{norm}', start_line={next_start_line}, "
                f"end_line={min(e_ln, next_start_line + MAX_READ_LINES - 1)})"
                if next_start_line is not None
                else None
            )
            return {
                "file_path": norm,
                "symbol": def_name,
                "start_line": s_ln,
                "end_line": clamped_end,
                "original_end_line": e_ln,
                "total_lines": total_lines,
                "next_start_line": next_start_line,
                "truncation_hint": hint,
                "view_mode": "body",
                "truncated": is_truncated,
                "content": _format_numbered(lines, s_ln, clamped_end),
            }

        def _read_cached(rel_path: str) -> tuple[str, str, list[str]] | None:
            nonlocal scanned_bytes, scanned_files, resource_limited
            norm_key = normalize_relative_posix(rel_path)
            if norm_key in file_cache:
                cached_text, _nbytes, cached_lines = file_cache[norm_key]
                return norm_key, cached_text, cached_lines
            if scanned_files >= self.sandbox.max_scan_files:
                resource_limited = True
                return None
            remaining_bytes = self.sandbox.max_scan_bytes - scanned_bytes
            if remaining_bytes <= 0:
                resource_limited = True
                return None
            try:
                norm, text, nbytes = self.sandbox.read_text(
                    norm_key, deadline=deadline, max_remaining_scan_bytes=remaining_bytes
                )
            except SandboxAccessError as exc:
                if exc.status_code == "SCAN_BUDGET_EXCEEDED":
                    resource_limited = True
                    return None
                raise
            scanned_files += 1
            scanned_bytes += nbytes
            lines = text.splitlines()
            file_cache[norm] = (text, nbytes, lines)
            return norm, text, lines

        def _extract_from(
            rel_path: str,
            names: set[str],
            *,
            qpair: tuple[str, str] | None = None,
            qonly: bool = False,
        ) -> None:
            if len(definitions) >= 3:
                return
            entry = _read_cached(rel_path)
            if entry is None:
                return
            norm, text, lines = entry
            for def_name, s_ln, e_ln, node in _find_defs_in_text(
                norm, text, names, qpair=qpair, qonly=qonly
            ):
                definitions.append(_build_def_item(norm, lines, def_name, s_ln, e_ln, node))

        origin_norm_cached: str | None = None
        origin_is_jsts = False
        import_cands_cached: list[tuple[str, str]] = []
        is_self_or_cls = qualified_pair is not None and qualified_pair[0] in {"self", "cls"}

        if raw_file is not None:
            if not isinstance(raw_file, str):
                raise SandboxAccessError("INVALID_ARGUMENT", "file_path must be string or null")
            norm_origin, origin_text, origin_bytes = self.sandbox.read_text(
                raw_file, deadline=deadline
            )
            primary_path = norm_origin
            origin_norm_cached = norm_origin
            origin_is_jsts = is_jsts_path(norm_origin)
            origin_lines_cached = origin_text.splitlines()
            file_cache[norm_origin] = (origin_text, origin_bytes, origin_lines_cached)
            scanned_files += 1
            scanned_bytes += origin_bytes

            # Pass 1: for Python Class.member (excluding self/cls), try exact qualified match
            # across origin -> imports -> .py repo files before falling back to bare leaf names.
            first_qonly = qualified_pair is not None and not origin_is_jsts and not is_self_or_cls
            for def_name, s_ln, e_ln, node in _find_defs_in_text(
                norm_origin,
                origin_text,
                target_names,
                qpair=qualified_pair,
                qonly=first_qonly,
            ):
                definitions.append(
                    _build_def_item(norm_origin, origin_lines_cached, def_name, s_ln, e_ln, node)
                )
            if not definitions:
                if origin_is_jsts:
                    import_cands_cached = resolve_jsts_import_candidates(
                        origin_text, symbol, norm_origin, self.sandbox.accessible_files
                    )
                    if not import_cands_cached and leaf != symbol:
                        import_cands_cached = resolve_jsts_import_candidates(
                            origin_text, leaf, norm_origin, self.sandbox.accessible_files
                        )
                else:
                    origin_tree = _parse_ast_safe(origin_text, norm_origin)
                    import_cands_cached = (
                        _resolve_import_candidates(
                            origin_tree, symbol, norm_origin, self.sandbox.accessible_files
                        )
                        if origin_tree is not None
                        else []
                    )
                for cand_file, cand_sym in import_cands_cached:
                    _extract_from(
                        cand_file,
                        {cand_sym, leaf},
                        qpair=qualified_pair,
                        qonly=first_qonly,
                    )
                    if definitions:
                        primary_path = cand_file
                        break

        # Qualified repo scan: Python only, never for self/cls or JS/TS origins, never re-reading.
        if (
            not definitions
            and qualified_pair is not None
            and not is_self_or_cls
            and not origin_is_jsts
        ):
            for rel in self.sandbox.sorted_files:
                if len(definitions) >= 3:
                    break
                if not rel.endswith(".py") or rel in file_cache:
                    continue
                if scanned_files >= self.sandbox.max_scan_files or (
                    scanned_bytes >= self.sandbox.max_scan_bytes
                ):
                    resource_limited = True
                    break
                _extract_from(rel, target_names, qpair=qualified_pair, qonly=True)
            if definitions and primary_path is None:
                primary_path = str(definitions[0]["file_path"])

        # Pass 2 (leaf fallback): always check cached origin & import_cands first with 0 extra I/O.
        if (
            not definitions
            and qualified_pair is not None
            and not origin_is_jsts
            and not is_self_or_cls
            and origin_norm_cached is not None
        ):
            origin_text_c, _nbytes, origin_lines_c = file_cache[origin_norm_cached]
            for def_name, s_ln, e_ln, node in _find_defs_in_text(
                origin_norm_cached, origin_text_c, target_names
            ):
                definitions.append(
                    _build_def_item(origin_norm_cached, origin_lines_c, def_name, s_ln, e_ln, node)
                )
            if definitions:
                resource_limited = False
            else:
                for cand_file, cand_sym in import_cands_cached:
                    _extract_from(cand_file, {cand_sym, leaf})
                    if definitions:
                        primary_path = cand_file
                        resource_limited = False
                        break

        if not definitions:
            # Prefer already-cached files first so Pass 1 can never starve Pass 2 lookups.
            for cached_rel in list(file_cache):
                if len(definitions) >= 3:
                    break
                if cached_rel == primary_path:
                    continue
                _extract_from(cached_rel, target_names)
            for rel in self.sandbox.sorted_files:
                if len(definitions) >= 3:
                    break
                if rel in file_cache:
                    continue
                if scanned_files >= self.sandbox.max_scan_files or (
                    scanned_bytes >= self.sandbox.max_scan_bytes
                ):
                    resource_limited = True
                    break
                _extract_from(rel, target_names)
            if definitions and primary_path is None:
                primary_path = str(definitions[0]["file_path"])

        if not definitions:
            return (
                {
                    "ok": False,
                    "status_code": "NOT_FOUND",
                    "symbol": symbol,
                    "definitions": [],
                    "truncated": False,
                },
                primary_path,
                symbol,
                0,
                False,
            )

        trimmed_defs = definitions[:3]
        reasons = []
        if any(item["truncated"] for item in trimmed_defs):
            reasons.append("LINE_LIMIT")
        if len(definitions) > 3:
            reasons.append("ITEM_LIMIT")
        if resource_limited and len(definitions) < 3:
            reasons.append("RESOURCE_LIMIT")
        truncated = bool(reasons)
        payload = {
            "ok": True,
            "status_code": "TRUNCATED" if truncated else "OK",
            "symbol": symbol,
            "definitions": trimmed_defs,
            "_reasons": reasons,
            "truncated": truncated,
        }
        return payload, primary_path, symbol, len(trimmed_defs), truncated

    def _exec_find_references(
        self, arguments: Mapping[str, Any], *, deadline: float
    ) -> tuple[dict[str, Any], str, int, bool]:
        symbol = _validate_symbol(arguments.get("symbol"))
        subdir = arguments.get("subdir")
        if subdir is not None and not isinstance(subdir, str):
            raise SandboxAccessError("INVALID_ARGUMENT", "subdir must be string or null")
        max_hits_raw = arguments.get("max_hits", MAX_REFERENCE_HITS)
        max_hits = _validate_int(max_hits_raw, "max_hits", minimum=1, maximum=MAX_REFERENCE_HITS)

        pattern = re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(symbol)}(?![A-Za-z0-9_$])")
        files = self.sandbox.filter_accessible_files(subdir=subdir, pattern="*")
        hits: list[dict[str, Any]] = []
        scanned_bytes = 0
        scanned_files = 0
        truncated = False

        reasons = []
        for rel in files:
            self.sandbox.check_deadline(deadline)
            remaining_bytes = self.sandbox.max_scan_bytes - scanned_bytes
            if scanned_files >= self.sandbox.max_scan_files or remaining_bytes <= 0:
                reasons.append("RESOURCE_LIMIT")
                truncated = True
                break
            try:
                _, text, nbytes = self.sandbox.read_text(
                    rel, deadline=deadline, max_remaining_scan_bytes=remaining_bytes
                )
            except SandboxAccessError as exc:
                if exc.status_code == "SCAN_BUDGET_EXCEEDED":
                    reasons.append("RESOURCE_LIMIT")
                    truncated = True
                    break
                raise
            scanned_files += 1
            scanned_bytes += nbytes
            for idx, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    snippet = self._redact_line(line.strip(), rel)
                    if len(snippet) > 160:
                        reasons.append("CHAR_LIMIT")
                    hits.append({"file_path": rel, "line": idx, "snippet": snippet[:160]})
                    if len(hits) >= max_hits:
                        reasons.append("ITEM_LIMIT")
                        truncated = True
                        break
            if len(hits) >= max_hits:
                break

        payload = {
            "ok": True,
            "status_code": "TRUNCATED" if truncated else "OK",
            "symbol": symbol,
            "hits": hits,
            "_reasons": reasons,
            "truncated": truncated,
        }
        return payload, symbol, len(hits), truncated

    def _exec_search_code(
        self, arguments: Mapping[str, Any], *, deadline: float
    ) -> tuple[dict[str, Any], int, bool]:
        query = _validate_literal_query(arguments.get("query"))
        path_glob = _validate_glob_pattern(arguments.get("path_glob"))
        raw_cs = arguments.get("case_sensitive", True)
        if type(raw_cs) is not bool:
            raise SandboxAccessError("INVALID_ARGUMENT", "case_sensitive must be a boolean")
        case_sensitive = raw_cs
        max_hits_raw = arguments.get("max_hits", MAX_SEARCH_HITS)
        max_hits = _validate_int(max_hits_raw, "max_hits", minimum=1, maximum=MAX_SEARCH_HITS)

        needle = query if case_sensitive else query.lower()
        files = self.sandbox.filter_accessible_files(pattern=path_glob)
        hits: list[dict[str, Any]] = []
        scanned_bytes = 0
        scanned_files = 0
        truncated = False

        reasons = []
        for rel in files:
            self.sandbox.check_deadline(deadline)
            remaining_bytes = self.sandbox.max_scan_bytes - scanned_bytes
            if scanned_files >= self.sandbox.max_scan_files or remaining_bytes <= 0:
                reasons.append("RESOURCE_LIMIT")
                truncated = True
                break
            try:
                _, text, nbytes = self.sandbox.read_text(
                    rel, deadline=deadline, max_remaining_scan_bytes=remaining_bytes
                )
            except SandboxAccessError as exc:
                if exc.status_code == "SCAN_BUDGET_EXCEEDED":
                    reasons.append("RESOURCE_LIMIT")
                    truncated = True
                    break
                raise
            scanned_files += 1
            scanned_bytes += nbytes
            for idx, line in enumerate(text.splitlines(), start=1):
                haystack = line if case_sensitive else line.lower()
                if needle in haystack:
                    snippet = self._redact_line(line.strip(), rel)
                    if len(snippet) > MAX_SEARCH_SNIPPET_CHARS:
                        reasons.append("CHAR_LIMIT")
                    hits.append(
                        {
                            "file_path": rel,
                            "line": idx,
                            "snippet": f"L{idx:04d}: {snippet[:MAX_SEARCH_SNIPPET_CHARS]}",
                        }
                    )
                    if len(hits) >= max_hits:
                        reasons.append("ITEM_LIMIT")
                        truncated = True
                        break
            if len(hits) >= max_hits:
                break

        payload = {
            "ok": True,
            "status_code": "TRUNCATED" if truncated else "OK",
            "query": query,
            "scanned_files": scanned_files,
            "hits": hits,
            "_reasons": reasons,
            "truncated": truncated,
        }
        return payload, len(hits), truncated

    def _exec_list_files(
        self, arguments: Mapping[str, Any], *, deadline: float
    ) -> tuple[dict[str, Any], int, bool]:
        self.sandbox.check_deadline(deadline)
        subdir = arguments.get("subdir")
        if subdir is not None and not isinstance(subdir, str):
            raise SandboxAccessError("INVALID_ARGUMENT", "subdir must be string or null")
        if isinstance(subdir, str) and subdir.strip() not in {"", "."}:
            normalize_relative_posix(subdir)
        pattern = arguments.get("pattern")
        if pattern is not None and not isinstance(pattern, str):
            raise SandboxAccessError("INVALID_ARGUMENT", "pattern must be string or null")
        max_files_raw = arguments.get("max_files", MAX_LIST_FILES)
        max_files = _validate_int(max_files_raw, "max_files", minimum=1, maximum=MAX_LIST_FILES)

        matched = self.sandbox.filter_accessible_files(subdir=subdir, pattern=pattern or "*")
        truncated = len(matched) > max_files
        selected = matched[:max_files]
        payload = {
            "ok": True,
            "status_code": "TRUNCATED" if truncated else "OK",
            "files": selected,
            "total_matched": len(matched),
            "truncated": truncated,
        }
        return payload, len(selected), truncated
