"""Pure-Python deterministic lexical block scanner and static import resolver for JS/TS."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from .languages import JAVASCRIPT_PROFILE

_JSTS_EXTENSIONS = JAVASCRIPT_PROFILE.source_extensions

_FUNC_DECL_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)
_CLASS_DECL_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
_VAR_ARROW_OR_OBJ_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
_TYPE_OR_IFACE_RE = re.compile(
    r"^\s*(?:export\s+)?(?:interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
_METHOD_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|readonly|override|async)\s+)*"
    r"(?:get\s+|set\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\([^;]*\)\s*(?::[^{;]+)?\{"
)
_CONTROL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "try",
        "finally",
        "do",
        "with",
        "return",
        "new",
        "typeof",
        "delete",
        "void",
        "case",
        "default",
    }
)
_GUARD_HEADER_RE = re.compile(r"^\s*(?:if|else\s+if|else|switch|case|try|catch|finally)\b")
_IMPORT_LINE_RE = re.compile(
    r"^\s*(?:import\b|export\s+.*\s+from\s+['\"]|(?:const|let|var)\s+.*=\s*require\s*\()"
)
_ES_NAMED_IMPORT_RE = re.compile(r"import\s+(?:type\s+)?\{([^}]*)\}\s+from\s+['\"]([^'\"]+)['\"]")
_ES_DEFAULT_IMPORT_RE = re.compile(
    r"import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,\s*\{([^}]*)\})?\s+from\s+['\"]([^'\"]+)['\"]"
)
_ES_STAR_IMPORT_RE = re.compile(
    r"import\s+\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+['\"]([^'\"]+)['\"]"
)
_CJS_DESTRUCT_REQUIRE_RE = re.compile(
    r"(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"
)
_CJS_DEFAULT_REQUIRE_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"
)


@dataclass(frozen=True, slots=True)
class JsBlock:
    """One brace-delimited JS/TS declaration block with 1-based inclusive line bounds."""

    kind: str
    name: str
    start_line: int
    end_line: int
    depth: int


def is_jsts_path(rel_path: str) -> bool:
    lower = rel_path.lower()
    return any(lower.endswith(ext) for ext in _JSTS_EXTENSIONS)


def _classify_block_header(
    lines: list[str], open_line: int, depth: int
) -> tuple[str, str, int] | None:
    """Inspect open_line (and up to 2 preceding lines for multi-line signatures)."""
    lo = max(1, open_line - 2)
    header_slice = lines[lo - 1 : open_line]
    # Try single line first, then joined multi-line signature
    candidates = [
        (lines[open_line - 1], open_line),
        (" ".join(s.strip() for s in header_slice), lo),
    ]
    for text, start_ln in candidates:
        m = _FUNC_DECL_RE.match(text)
        if m:
            kind = "async function" if "async " in text.split("function")[0] else "function"
            return kind, m.group(1), start_ln
        m = _CLASS_DECL_RE.match(text)
        if m:
            return "class", m.group(1), start_ln
        m = _VAR_ARROW_OR_OBJ_RE.match(text)
        if m and ("=>" in text or "function" in text or "{" in text):
            kind = "arrow" if "=>" in text else "const"
            return kind, m.group(1), start_ln
        m = _TYPE_OR_IFACE_RE.match(text)
        if m:
            return "type", m.group(1), start_ln
        if depth >= 1:
            m = _METHOD_DECL_RE.match(text)
            if m and m.group(1) not in _CONTROL_KEYWORDS:
                return "method", m.group(1), start_ln
    return None


def scan_jsts_blocks(source: str) -> tuple[list[JsBlock], bool]:
    """Scan JS/TS brace blocks while skipping strings, templates, and comments."""
    lines = source.splitlines()
    blocks: list[JsBlock] = []
    # Stack holds (open_line, depth_before, optional_header_info)
    brace_stack: list[tuple[int, int, tuple[str, str, int] | None]] = []
    # Track template literal expression `${ ... }` brace depths
    template_expr_depths: list[int] = []

    i = 0
    n = len(source)
    line = 1
    state = "code"  # code | line_comment | block_comment | single | double | template
    balanced = True

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1
            if state == "line_comment":
                state = "code"
            i += 1
            continue

        if state == "line_comment":
            i += 1
            continue

        if state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
            else:
                i += 1
            continue

        if state == "single":
            if ch == "\\":
                i += 2
            elif ch == "'":
                state = "code"
                i += 1
            else:
                i += 1
            continue

        if state == "double":
            if ch == "\\":
                i += 2
            elif ch == '"':
                state = "code"
                i += 1
            else:
                i += 1
            continue

        if state == "template":
            if ch == "\\":
                i += 2
            elif ch == "`":
                state = "code"
                i += 1
            elif ch == "$" and nxt == "{":
                template_expr_depths.append(len(brace_stack))
                brace_stack.append((line, len(brace_stack), None))
                state = "code"
                i += 2
            else:
                i += 1
            continue

        # state == "code"
        if ch == "/" and nxt == "/":
            state = "line_comment"
            i += 2
            continue
        if ch == "/" and nxt == "*":
            state = "block_comment"
            i += 2
            continue
        if ch == "'":
            state = "single"
            i += 1
            continue
        if ch == '"':
            state = "double"
            i += 1
            continue
        if ch == "`":
            state = "template"
            i += 1
            continue

        if ch == "{":
            depth = len(brace_stack)
            info = _classify_block_header(lines, line, depth)
            brace_stack.append((line, depth, info))
            i += 1
            continue

        if ch == "}":
            if not brace_stack:
                balanced = False
                i += 1
                continue
            _open_ln, depth, info = brace_stack.pop()
            if template_expr_depths and template_expr_depths[-1] == depth:
                template_expr_depths.pop()
                state = "template"
                i += 1
                continue
            if info is not None:
                kind, name, start_ln = info
                # Include decorators directly above start_ln (TS decorators `@Get(...)`)
                while start_ln > 1 and lines[start_ln - 2].lstrip().startswith("@"):
                    start_ln -= 1
                blocks.append(
                    JsBlock(
                        kind=kind,
                        name=name,
                        start_line=start_ln,
                        end_line=line,
                        depth=depth,
                    )
                )
            i += 1
            continue

        i += 1

    if brace_stack or state in {"block_comment", "single", "double", "template"}:
        balanced = False

    blocks.sort(key=lambda b: (b.start_line, -(b.end_line - b.start_line)))
    return blocks, balanced


def collect_jsts_import_lines(lines: list[str]) -> list[int]:
    """Collect 1-based line numbers of import/require statements (including multi-line imports)."""
    selected: set[int] = set()
    i = 0
    total = len(lines)
    while i < total:
        line_text = lines[i]
        if _IMPORT_LINE_RE.match(line_text):
            selected.add(i + 1)
            # Multi-line ES import { ... } from '...'
            if (
                line_text.lstrip().startswith("import")
                and "from" not in line_text
                and ";" not in line_text
            ):
                j = i + 1
                while j < min(total, i + 15):
                    selected.add(j + 1)
                    if "from" in lines[j] or ";" in lines[j]:
                        break
                    j += 1
                i = j + 1
                continue
        i += 1
    return sorted(selected)


def collect_jsts_guard_lines(
    lines: list[str],
    start_line: int,
    end_line: int,
    hop_lines: set[int],
) -> set[int]:
    """Collect control-flow guard headers inside [start_line, end_line] preceding hops."""
    if not hop_lines:
        return set()
    max_hop = max(hop_lines)
    guards: set[int] = set()
    for ln in range(start_line, min(end_line, max_hop) + 1):
        if _GUARD_HEADER_RE.match(lines[ln - 1]):
            guards.add(ln)
    return guards


def find_jsts_symbol_definitions(
    source: str,
    target_names: set[str],
) -> list[tuple[str, int, int]]:
    """Find JS/TS function, class, method, arrow, type, or constant definitions by static scan."""
    blocks, _ = scan_jsts_blocks(source)
    hits: list[tuple[str, int, int]] = []
    seen: set[tuple[int, int]] = set()

    for blk in blocks:
        if blk.name in target_names:
            span = (blk.start_line, blk.end_line)
            if span not in seen:
                seen.add(span)
                hits.append((blk.name, blk.start_line, blk.end_line))

    # Also match single-line const/let/var/type/export assignments not opening a brace block
    lines = source.splitlines()
    for idx, line_text in enumerate(lines, start=1):
        m = _VAR_ARROW_OR_OBJ_RE.match(line_text) or _TYPE_OR_IFACE_RE.match(line_text)
        if not m:
            continue
        name = m.group(1)
        if name not in target_names:
            continue
        if any(s <= idx <= e for _, s, e in hits):
            continue
        # Extend through terminating semicolon or short multi-line literal (max 10 lines)
        end_ln = idx
        if ";" not in line_text and "=" in line_text:
            for probe in range(idx + 1, min(len(lines), idx + 10) + 1):
                end_ln = probe
                if ";" in lines[probe - 1]:
                    break
        span = (idx, end_ln)
        if span not in seen:
            seen.add(span)
            hits.append((name, idx, end_ln))

    hits.sort(key=lambda item: (item[1], item[2]))
    return hits


def _resolve_relative_jsts_module(
    origin_rel_path: str,
    specifier: str,
    accessible_files: frozenset[str],
) -> list[str]:
    if not specifier.startswith("."):
        return []
    origin_parts = origin_rel_path.split("/")[:-1]
    raw_parts = [*origin_parts, *specifier.split("/")]
    resolved_parts: list[str] = []
    for part in raw_parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not resolved_parts:
                return []
            resolved_parts.pop()
        else:
            resolved_parts.append(part)
    if not resolved_parts:
        return []

    base = "/".join(resolved_parts)
    candidates: list[str] = []

    # Exact match first
    if base in accessible_files:
        candidates.append(base)

    # TypeScript ESM convention: `import ... from './foo.js'` resolves to `foo.ts` / `foo.tsx`
    stem = base
    suffix = PurePosixPath(base).suffix.lower()
    if suffix in {".js", ".mjs", ".cjs"}:
        stem = base[: -len(suffix)]
        for ts_ext in (".ts", ".tsx", ".mts", ".cts"):
            cand = f"{stem}{ts_ext}"
            if cand in accessible_files and cand not in candidates:
                candidates.append(cand)

    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        cand = f"{base}{ext}"
        if cand in accessible_files and cand not in candidates:
            candidates.append(cand)
    for idx_name in ("index.ts", "index.tsx", "index.js", "index.jsx"):
        cand = f"{base}/{idx_name}"
        if cand in accessible_files and cand not in candidates:
            candidates.append(cand)

    return candidates


def resolve_jsts_import_candidates(
    source: str,
    symbol: str,
    origin_rel_path: str,
    accessible_files: frozenset[str],
) -> list[tuple[str, str]]:
    """Resolve static relative ES import / CommonJS require references to (rel_file, target_sym)."""
    parts = symbol.split(".")
    head = parts[0]
    tail = parts[-1]
    out: list[tuple[str, str]] = []

    def _add(specifier: str, target_sym: str) -> None:
        for fpath in _resolve_relative_jsts_module(origin_rel_path, specifier, accessible_files):
            item = (fpath, target_sym)
            if item not in out:
                out.append(item)

    def _parse_named_clause(clause: str, specifier: str) -> None:
        for raw_item in clause.split(","):
            piece = raw_item.strip()
            if not piece:
                continue
            if piece.startswith("type "):
                piece = piece[5:].strip()
            if " as " in piece:
                orig, alias = [p.strip() for p in piece.split(" as ", 1)]
            elif ":" in piece:
                orig, alias = [p.strip() for p in piece.split(":", 1)]
            else:
                orig = alias = piece
            if alias in {symbol, head}:
                _add(specifier, orig if alias == symbol else tail)

    for m in _ES_NAMED_IMPORT_RE.finditer(source):
        _parse_named_clause(m.group(1), m.group(2))

    for m in _ES_DEFAULT_IMPORT_RE.finditer(source):
        default_name, named_clause, specifier = m.group(1), m.group(2), m.group(3)
        if default_name in {symbol, head}:
            _add(specifier, tail)
        if named_clause:
            _parse_named_clause(named_clause, specifier)

    for m in _ES_STAR_IMPORT_RE.finditer(source):
        ns_name, specifier = m.group(1), m.group(2)
        if ns_name == head:
            _add(specifier, tail)

    for m in _CJS_DESTRUCT_REQUIRE_RE.finditer(source):
        _parse_named_clause(m.group(1), m.group(2))

    for m in _CJS_DEFAULT_REQUIRE_RE.finditer(source):
        local_name, specifier = m.group(1), m.group(2)
        if local_name in {symbol, head}:
            _add(specifier, tail)

    return out
