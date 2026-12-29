"""Channel B: 0-Token deterministic AST/lexical high-risk Sink fallback scanner."""

from __future__ import annotations

import ast
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..jsts_lexer import is_jsts_path, scan_jsts_blocks
from ..models import NormalizedFinding, TraceHop, compute_finding_id
from ..tools.sandbox import SandboxAccessError, StagingFileSandbox

FALLBACK_CHECKER_ID = "deterministic_sink_fallback"
FALLBACK_ENTRYPOINT_ATTR = "SinkFallback"
MAX_FALLBACK_SCAN_FILES = 500
MAX_FALLBACK_SCAN_BYTES = 2 * 1024 * 1024
MAX_FALLBACK_TIMEOUT_SECONDS = 2.0
MAX_AST_DEPTH = 64
MAX_AST_NODES = 10_000
DEFAULT_MAX_PER_FILE = 2
_MAX_CONST_DEPTH = 4

_LOW_PRIORITY_PREFIXES = ("scripts/", "openspec/", "examples/", "benchmarks/", "fixtures/")
_CWE_WEIGHT = {
    "CWE-78": 0,
    "CWE-94": 0,
    "CWE-918": 1,
    "CWE-22": 2,
}
_HTTP_CLIENT_CLASSES: frozenset[str] = frozenset(
    {"ClientSession", "Session", "Client", "AsyncClient", "PoolManager"}
)
_NON_HTTP_RECEIVER_NAMES: frozenset[str] = frozenset(
    {
        "dict",
        "map",
        "mapping",
        "handlers",
        "handler",
        "headers",
        "header",
        "params",
        "param",
        "query",
        "kwargs",
        "args",
        "config",
        "cfg",
        "settings",
        "options",
        "opts",
        "env",
        "environ",
        "cache",
        "store",
        "registry",
        "meta",
        "metadata",
        "attrs",
        "state",
        "data",
        "row",
        "record",
        "item",
        "entry",
        "obj",
        "node",
        "keys",
        "aliases",
        "locks",
        "failures",
        "verifiers",
        "tokens",
    }
)
_SHELL_INTERPRETERS: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "powershell", "pwsh", "env"}
)
_PY_TIER0_DIRECT_FSIGS: frozenset[str] = frozenset(
    {"os.system", "os.popen", "eval", "exec", "pickle.loads", "pickle.load", "marshal.loads"}
)
_PY_WRITE_PATH_FSIGS: frozenset[str] = frozenset(
    {
        "pathlib.Path.write_text",
        "pathlib.Path.write_bytes",
        "shutil.copy",
        "shutil.copy2",
        "shutil.move",
    }
)
_JS_TIER0_DIRECT_FSIGS: frozenset[str] = frozenset(
    {"child_process.exec", "child_process.execSync", "exec", "execSync", "eval", "Function"}
)
_JS_SPAWN_FSIGS: frozenset[str] = frozenset(
    {
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "spawn",
        "spawnSync",
        "execFile",
        "execFileSync",
    }
)
_JS_WRITE_FSIGS: frozenset[str] = frozenset(
    {"fs.writeFile", "fs.writeFileSync", "fs.promises.writeFile", "writeFile", "writeFileSync"}
)
_HIGH_SURFACE_PATH_TOKENS: frozenset[str] = frozenset(
    {
        "server",
        "web",
        "http",
        "https",
        "api",
        "route",
        "routes",
        "router",
        "handler",
        "handlers",
        "endpoint",
        "endpoints",
        "view",
        "views",
        "controller",
        "controllers",
        "client",
        "proxy",
        "gateway",
        "rpc",
        "acp",
        "mcp",
        "lfs",
        "bundle",
        "archive",
        "extract",
        "upload",
        "download",
        "webhook",
        "auth",
        "session",
        "middleware",
    }
)
_INBOUND_CONTENT_MARKERS: tuple[str, ...] = (
    "@app.route",
    "@router.",
    "fastapi",
    "wsgi",
    "asgi",
    "aiohttp.web",
    "createserver",
    "express(",
    "req.query",
    "req.body",
    "req.params",
    "request.args",
    "request.json",
    "parse_qs",
    "z.object(",
)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_JS_SHELL_OPT_RE = re.compile(r"""\bshell\s*:\s*(?:true\b|['"][^'"]+['"])""")
_JS_FIRST_ARG_CONST_STR_RE = re.compile(r"""^\s*['"]([^'"\\]+)['"]\s*(?:,|$)""")

# JS/TS import/require extraction patterns
_JS_IMPORT_NAMED_RE = re.compile(
    r"""import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_JS_IMPORT_DEFAULT_RE = re.compile(
    r"""import\s+(?:\*\s+as\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s*['"]([^'"]+)['"]""",
)
_JS_REQUIRE_DESTRUCT_RE = re.compile(
    r"""(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""",
)
_JS_REQUIRE_DEFAULT_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""",
)

_JS_BARE_TO_MODULE: dict[str, str] = {
    "exec": "child_process",
    "execSync": "child_process",
    "execFile": "child_process",
    "execFileSync": "child_process",
    "spawn": "child_process",
    "spawnSync": "child_process",
    "readFile": "fs",
    "readFileSync": "fs",
    "writeFile": "fs",
    "writeFileSync": "fs",
    "createReadStream": "fs",
}
_JS_GLOBAL_SINKS: frozenset[str] = frozenset({"eval", "Function", "fetch"})


@dataclass(frozen=True, slots=True)
class SinkRuleSpec:
    fsig: str
    args: tuple[int | str, ...]
    cwe_tag: str


@dataclass(frozen=True, slots=True)
class FallbackScanResult:
    findings: list[NormalizedFinding]
    total_matched_before_cap: int
    truncated_by_cap: bool
    scan_limit_hit: bool


def extract_sink_rules(merged_rules: Sequence[Mapping[str, Any]]) -> tuple[SinkRuleSpec, ...]:
    """Extract normalized FuncCallTaintSink rules from merged YASA rule bundle."""
    seen: dict[str, SinkRuleSpec] = {}
    for entry in merged_rules:
        sinks_obj = entry.get("sinks")
        if not isinstance(sinks_obj, Mapping):
            continue
        func_sinks = sinks_obj.get("FuncCallTaintSink")
        if not isinstance(func_sinks, list):
            continue
        for item in func_sinks:
            if not isinstance(item, Mapping):
                continue
            fsig = str(item.get("fsig", "")).strip()
            if not fsig:
                continue
            raw_args = item.get("args", [0])
            args_tuple: tuple[int | str, ...] = (
                tuple(a for a in raw_args if isinstance(a, int | str))
                if isinstance(raw_args, list)
                else (0,)
            )
            cwe_tag = str(item.get("attribute") or "CWE-78:CommandInjection").strip()
            if fsig not in seen:
                seen[fsig] = SinkRuleSpec(fsig=fsig, args=args_tuple, cwe_tag=cwe_tag)
    return tuple(seen.values())


@dataclass(frozen=True, slots=True)
class _RawFallbackHit:
    rel_path: str
    line: int
    enclosing: str
    rule: SinkRuleSpec
    snippet: str
    risk_tier: int
    surface_rank: int


def _normalize_posix_rel(rel_path: str) -> str:
    return rel_path.replace("\\", "/")


def _is_low_priority_path(rel_path: str) -> bool:
    low = _normalize_posix_rel(rel_path).lower()
    if any(low.startswith(prefix) for prefix in _LOW_PRIORITY_PREFIXES):
        return True
    parts = low.split("/")
    if any(seg == "__tests__" for seg in parts[:-1]):
        return True
    name = parts[-1]
    return ".test." in name or ".spec." in name or name.startswith("test_")


def _tokenize_path(rel_path: str) -> set[str]:
    norm = _normalize_posix_rel(rel_path)
    tokens: set[str] = set()
    for segment in norm.split("/"):
        for dot_part in segment.split("."):
            split_camel = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", dot_part)
            for piece in re.split(r"[\s_-]+", split_camel):
                cleaned = piece.strip().lower()
                if cleaned:
                    tokens.add(cleaned)
    return tokens


def _compute_surface_rank(rel_path: str, text_lower: str) -> int:
    if _is_low_priority_path(rel_path):
        return 2
    if _tokenize_path(rel_path) & _HIGH_SURFACE_PATH_TOKENS:
        return 0
    if any(marker in text_lower for marker in _INBOUND_CONTENT_MARKERS):
        return 0
    return 1


def _cwe_rank(cwe_tag: str) -> int:
    prefix = cwe_tag.split(":", 1)[0].strip().upper()
    return _CWE_WEIGHT.get(prefix, 3)


def _const_str_basename(value: str) -> str:
    tail = value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].strip().lower()
    if tail.endswith(".exe"):
        tail = tail[:-4]
    return tail


def _is_http_instance_rule(rule: SinkRuleSpec) -> bool:
    parts = rule.fsig.split(".")
    if len(parts) < 3 or not parts[-2][:1].isupper():
        return False
    return rule.cwe_tag.upper().startswith("CWE-918") or parts[-2] in _HTTP_CLIENT_CLASSES


def _is_non_http_receiver(resolved_name: str) -> bool:
    recv_chain = resolved_name.rsplit(".", 1)[0]
    tail = recv_chain.rsplit(".", 1)[-1].strip("_").lower()
    if not tail:
        return False
    if tail in _NON_HTTP_RECEIVER_NAMES:
        return True
    sub_parts = [p for p in tail.split("_") if p]
    return bool(sub_parts and sub_parts[-1] in _NON_HTTP_RECEIVER_NAMES)


def _is_constant_py_expr(node: ast.AST, depth: int = 0) -> bool:
    """Bounded-depth check whether a Python AST expression is purely constant/static."""
    if depth > _MAX_CONST_DEPTH:
        return False
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd | ast.USub | ast.Not):
        return _is_constant_py_expr(node.operand, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_constant_py_expr(node.left, depth + 1) and _is_constant_py_expr(
            node.right, depth + 1
        )
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return all(_is_constant_py_expr(el, depth + 1) for el in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (k is None or _is_constant_py_expr(k, depth + 1)) and _is_constant_py_expr(v, depth + 1)
            for k, v in zip(node.keys, node.values, strict=True)
        )
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    return False


def _dotted_name_from_ast(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    depth = 0
    while isinstance(cur, ast.Attribute) and depth < 16:
        parts.append(cur.attr)
        cur = cur.value
        depth += 1
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    if isinstance(cur, ast.Call) and depth > 0:
        inner = _dotted_name_from_ast(cur.func)
        if inner is not None:
            parts.append(inner)
            return ".".join(reversed(parts))
    return None


def _build_py_imports(tree: ast.AST) -> tuple[dict[str, str], set[str]]:
    """Map local import aliases -> canonical module/symbol and collect imported root modules."""
    aliases: dict[str, str] = {}
    imported_roots: set[str] = set()
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".", 1)[0]
                aliases[local] = alias.name if alias.asname else alias.name.split(".", 1)[0]
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases, imported_roots


def _resolve_py_call_name(
    raw_name: str,
    aliases: Mapping[str, str],
) -> str:
    head, *rest = raw_name.split(".")
    if head in aliases:
        resolved_head = aliases[head]
        return ".".join([resolved_head, *rest]) if rest else resolved_head
    return raw_name


def _match_py_sink(
    resolved_name: str,
    imported_roots: set[str],
    sink_rules: Sequence[SinkRuleSpec],
) -> SinkRuleSpec | None:
    for rule in sink_rules:
        if resolved_name == rule.fsig:
            return rule
        # Handle class-instance method rules (e.g. aiohttp.ClientSession.get, pathlib.Path.open)
        # while avoiding submodule functions such as urllib.request.urlopen.
        parts = rule.fsig.split(".")
        if len(parts) >= 3 and parts[-2][:1].isupper() and parts[0] in imported_roots:
            method_tail = parts[-1]
            if "." in resolved_name and resolved_name.endswith(f".{method_tail}"):
                if _is_http_instance_rule(rule) and _is_non_http_receiver(resolved_name):
                    continue
                return rule
    return None


def _py_call_has_non_constant_arg(call: ast.Call, rule: SinkRuleSpec) -> bool:
    # For pathlib.Path instance methods (e.g. config_path.open('w'), p.read_text()),
    # the path receiver itself carries the potentially tainted path.
    if rule.fsig.startswith("pathlib.Path.") and isinstance(call.func, ast.Attribute):
        recv = call.func.value
        if isinstance(recv, ast.Call):
            if any(not _is_constant_py_expr(a) for a in recv.args):
                return True
        elif not _is_constant_py_expr(recv):
            return True

    checked: list[ast.AST] = []
    if "*" in rule.args or not rule.args:
        checked.extend(call.args)
        checked.extend(kw.value for kw in call.keywords if kw.arg not in {"shell", "encoding"})
    else:
        for idx in rule.args:
            if isinstance(idx, int) and 0 <= idx < len(call.args):
                checked.append(call.args[idx])
        if not checked:
            checked.extend(
                kw.value for kw in call.keywords if kw.arg in {"args", "cmd", "url", "file", "path"}
            )

    if not checked:
        return False
    return not all(_is_constant_py_expr(expr) for expr in checked)


def _py_sink_risk_tier(call: ast.Call, rule: SinkRuleSpec) -> int:
    fsig = rule.fsig
    cwe_upper = rule.cwe_tag.upper()

    if fsig in _PY_TIER0_DIRECT_FSIGS or cwe_upper.startswith("CWE-94"):
        return 0
    if fsig == "yaml.load":
        loader_kw = next((kw.value for kw in call.keywords if kw.arg == "Loader"), None)
        loader_name = _dotted_name_from_ast(loader_kw) if loader_kw is not None else ""
        return 2 if (loader_name and "SafeLoader" in loader_name) else 0

    if fsig.startswith("subprocess."):
        shell_kw = next((kw.value for kw in call.keywords if kw.arg == "shell"), None)
        if shell_kw is not None:
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                return 0
            if not (isinstance(shell_kw, ast.Constant) and shell_kw.value is False):
                return 0

        cmd_expr: ast.AST | None = call.args[0] if call.args else None
        if cmd_expr is None:
            cmd_expr = next((kw.value for kw in call.keywords if kw.arg == "args"), None)
        if cmd_expr is None or not isinstance(cmd_expr, ast.List | ast.Tuple) or not cmd_expr.elts:
            return 0
        first_el = cmd_expr.elts[0]
        if not (isinstance(first_el, ast.Constant) and isinstance(first_el.value, str)):
            return 0
        if _const_str_basename(first_el.value) in _SHELL_INTERPRETERS:
            return 0
        return 3

    if cwe_upper.startswith("CWE-918") or fsig in _PY_WRITE_PATH_FSIGS:
        return 1

    if fsig in {"open", "pathlib.Path.open"}:
        mode_expr: ast.AST | None = None
        if fsig == "open" and len(call.args) >= 2:
            mode_expr = call.args[1]
        elif fsig == "pathlib.Path.open" and len(call.args) >= 1:
            mode_expr = call.args[0]
        if mode_expr is None:
            mode_expr = next((kw.value for kw in call.keywords if kw.arg == "mode"), None)
        if mode_expr is not None:
            if isinstance(mode_expr, ast.Constant) and isinstance(mode_expr.value, str):
                if any(ch in mode_expr.value for ch in ("w", "a", "x", "+")):
                    return 1
            else:
                return 1
        return 2

    return 2


def _scan_python_file(
    rel_path: str,
    text: str,
    sink_rules: Sequence[SinkRuleSpec],
    *,
    surface_rank: int,
    deadline: float,
) -> list[_RawFallbackHit]:
    """Return structured Channel B hits for one authorized Python file."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []

    aliases, imported_roots = _build_py_imports(tree)
    lines = text.splitlines()
    hits: list[_RawFallbackHit] = []

    stack: list[tuple[ast.AST, int, str]] = [(tree, 0, "<module>")]
    visited = 0
    while stack:
        StagingFileSandbox.check_deadline(deadline)
        node, depth, enclosing = stack.pop()
        if depth > MAX_AST_DEPTH:
            break
        visited += 1
        if visited > MAX_AST_NODES:
            break

        next_enclosing = enclosing
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            next_enclosing = node.name

        if isinstance(node, ast.Call):
            raw_name = _dotted_name_from_ast(node.func)
            if raw_name is not None:
                resolved = _resolve_py_call_name(raw_name, aliases)
                rule = _match_py_sink(resolved, imported_roots, sink_rules)
                if rule is not None and _py_call_has_non_constant_arg(node, rule):
                    ln = getattr(node, "lineno", 1)
                    snippet = lines[ln - 1].strip() if 1 <= ln <= len(lines) else ""
                    risk_tier = _py_sink_risk_tier(node, rule)
                    hits.append(
                        _RawFallbackHit(
                            rel_path=rel_path,
                            line=ln,
                            enclosing=enclosing,
                            rule=rule,
                            snippet=snippet,
                            risk_tier=risk_tier,
                            surface_rank=surface_rank,
                        )
                    )

        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            stack.append((child, depth + 1, next_enclosing))

    return hits


def _normalize_js_module(raw_mod: str) -> str:
    mod = raw_mod.strip()
    if mod.startswith("node:"):
        mod = mod[5:]
    if mod == "fs/promises":
        return "fs.promises"
    return mod


def _parse_js_imports(text: str) -> tuple[dict[str, str], set[str]]:
    """Map local JS/TS identifiers -> canonical module/symbol and track imported modules."""
    aliases: dict[str, str] = {}
    modules: set[str] = set()

    for m in _JS_IMPORT_NAMED_RE.finditer(text):
        mod = _normalize_js_module(m.group(2))
        modules.add(mod)
        modules.add(mod.split(".", 1)[0])
        for spec in m.group(1).split(","):
            cleaned = spec.strip()
            if not cleaned:
                continue
            if " as " in cleaned:
                orig, alias = (p.strip() for p in cleaned.split(" as ", 1))
                aliases[alias] = f"{mod}.{orig}"
            else:
                aliases[cleaned] = f"{mod}.{cleaned}"

    for m in _JS_IMPORT_DEFAULT_RE.finditer(text):
        mod = _normalize_js_module(m.group(2))
        modules.add(mod)
        modules.add(mod.split(".", 1)[0])
        aliases[m.group(1)] = mod

    for m in _JS_REQUIRE_DESTRUCT_RE.finditer(text):
        mod = _normalize_js_module(m.group(2))
        modules.add(mod)
        modules.add(mod.split(".", 1)[0])
        for spec in m.group(1).split(","):
            cleaned = spec.strip()
            if not cleaned:
                continue
            if ":" in cleaned:
                orig, alias = (p.strip() for p in cleaned.split(":", 1))
                aliases[alias] = f"{mod}.{orig}"
            else:
                aliases[cleaned] = f"{mod}.{cleaned}"

    for m in _JS_REQUIRE_DEFAULT_RE.finditer(text):
        mod = _normalize_js_module(m.group(2))
        modules.add(mod)
        modules.add(mod.split(".", 1)[0])
        aliases[m.group(1)] = mod

    return aliases, modules


def _js_args_are_pure_literals(arg_slice: str) -> bool:
    """Return True if a JS/TS call argument list contains only static literals (no vars/${})."""
    stripped = arg_slice.strip()
    if not stripped:
        return True

    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if ch.isspace() or ch in ",[]{}():":
            i += 1
            continue
        if ch in ("'", '"'):
            q = ch
            i += 1
            while i < n:
                if stripped[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if stripped[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            i += 1
            while i < n:
                if stripped[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if stripped[i] == "$" and i + 1 < n and stripped[i + 1] == "{":
                    # Template interpolation => non-constant!
                    return False
                if stripped[i] == "`":
                    i += 1
                    break
                i += 1
            continue
        if ch.isdigit() or (ch in "+-" and i + 1 < n and stripped[i + 1].isdigit()):
            i += 1
            while i < n and (stripped[i].isdigit() or stripped[i] in ".eExXabcdefABCDEF"):
                i += 1
            continue
        if ch.isalpha() or ch in "_$":
            start = i
            while i < n and (stripped[i].isalnum() or stripped[i] in "_$"):
                i += 1
            word = stripped[start:i]
            if word in {"true", "false", "null", "undefined"}:
                continue
            # Allow plain object literal keys (word followed by ':')
            j = i
            while j < n and stripped[j].isspace():
                j += 1
            if j < n and stripped[j] == ":":
                continue
            return False
        # Any other operator/token conservatively treated as non-constant
        return False
    return True


def _extract_balanced_parens(text: str, open_idx: int) -> str | None:
    """Extract content inside (...) starting at open_idx while respecting quotes/comments."""
    n = len(text)
    if open_idx >= n or text[open_idx] != "(":
        return None
    depth = 1
    i = open_idx + 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch in ("'", '"'):
            q = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == "`":
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
        i += 1
    return None


def _strip_js_comments_preserve_lines(text: str) -> str:
    """Replace comments with spaces preserving exact line offsets; keep template/string markers."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_JS_CALL_RE = re.compile(r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$.]*)\s*\(")
_REGEX_BEFORE_DOT_EXEC_RE = re.compile(r"/[^/\r\n]+/[a-zA-Z]*\s*\.\s*exec\s*$")


def _match_js_sink(
    raw_call: str,
    aliases: Mapping[str, str],
    imported_modules: set[str],
    sink_rules: Sequence[SinkRuleSpec],
) -> SinkRuleSpec | None:
    head, *rest = raw_call.split(".")
    resolved = ".".join([aliases[head], *rest]) if head in aliases else raw_call

    for rule in sink_rules:
        if resolved == rule.fsig:
            if "." not in rule.fsig and rule.fsig not in _JS_GLOBAL_SINKS:
                req_mod = _JS_BARE_TO_MODULE.get(rule.fsig)
                if req_mod and req_mod not in imported_modules:
                    continue
            return rule
        # Bare rule matching canonicalized module.func (e.g., child_process.exec -> exec rule)
        if resolved.endswith(f".{rule.fsig}") and "." not in rule.fsig:
            req_mod = _JS_BARE_TO_MODULE.get(rule.fsig)
            if req_mod and resolved.startswith(f"{req_mod}."):
                return rule
    return None


def _js_sink_risk_tier(rule: SinkRuleSpec, arg_slice: str) -> int:
    fsig = rule.fsig
    cwe_upper = rule.cwe_tag.upper()
    if fsig in _JS_TIER0_DIRECT_FSIGS or cwe_upper.startswith("CWE-94"):
        return 0
    if fsig in _JS_SPAWN_FSIGS:
        if _JS_SHELL_OPT_RE.search(arg_slice):
            return 0
        m = _JS_FIRST_ARG_CONST_STR_RE.match(arg_slice)
        if m is not None and _const_str_basename(m.group(1)) not in _SHELL_INTERPRETERS:
            return 3
        return 0
    if cwe_upper.startswith("CWE-918") or fsig in _JS_WRITE_FSIGS:
        return 1
    return 2


def _scan_jsts_file(
    rel_path: str,
    text: str,
    sink_rules: Sequence[SinkRuleSpec],
    *,
    surface_rank: int,
    deadline: float,
) -> list[_RawFallbackHit]:
    aliases, imported_modules = _parse_js_imports(text)
    cleaned = _strip_js_comments_preserve_lines(text)
    lines = text.splitlines()
    blocks, _balanced = scan_jsts_blocks(text)

    hits: list[_RawFallbackHit] = []
    for match in _JS_CALL_RE.finditer(cleaned):
        StagingFileSandbox.check_deadline(deadline)
        raw_call = match.group(1)
        start_pos = match.start()

        # Skip function declarations ("function exec(")
        prefix_before = cleaned[max(0, start_pos - 24) : start_pos]
        if re.search(r"\bfunction\s+$", prefix_before):
            continue
        # Exclude regex literal receiver: /pat/g.exec(...)
        if raw_call == "exec" and _REGEX_BEFORE_DOT_EXEC_RE.search(
            cleaned[max(0, start_pos - 80) : match.end() - 1]
        ):
            continue
        # Exclude unimported receiver.exec(...) (e.g. regex.exec / db.exec)
        if "." in raw_call and raw_call.endswith(".exec"):
            recv = raw_call.rsplit(".", 1)[0]
            if aliases.get(recv, recv) != "child_process":
                continue

        rule = _match_js_sink(raw_call, aliases, imported_modules, sink_rules)
        if rule is None:
            continue

        open_paren = match.end() - 1
        arg_slice = _extract_balanced_parens(cleaned, open_paren)
        if arg_slice is None or _js_args_are_pure_literals(arg_slice):
            continue

        ln = cleaned.count("\n", 0, start_pos) + 1
        enclosing = "<module>"
        for blk in blocks:
            if blk.start_line <= ln <= blk.end_line:
                enclosing = blk.name
        snippet = lines[ln - 1].strip() if 1 <= ln <= len(lines) else ""
        risk_tier = _js_sink_risk_tier(rule, arg_slice)
        hits.append(
            _RawFallbackHit(
                rel_path=rel_path,
                line=ln,
                enclosing=enclosing,
                rule=rule,
                snippet=snippet,
                risk_tier=risk_tier,
                surface_rank=surface_rank,
            )
        )

    return hits


def _select_with_per_file_diversity(
    pool: Sequence[_RawFallbackHit],
    limit: int,
    *,
    max_per_file: int = DEFAULT_MAX_PER_FILE,
) -> list[_RawFallbackHit]:
    """Two-pass selection: cap per-file slots first, then deterministically backfill."""
    if limit <= 0 or not pool:
        return []
    selected: list[_RawFallbackHit] = []
    overflow: list[_RawFallbackHit] = []
    per_file: dict[str, int] = {}

    for hit in pool:
        if len(selected) >= limit:
            break
        count = per_file.get(hit.rel_path, 0)
        if count < max_per_file:
            selected.append(hit)
            per_file[hit.rel_path] = count + 1
        else:
            overflow.append(hit)

    if len(selected) < limit and overflow:
        selected.extend(overflow[: limit - len(selected)])
    return selected


def scan_deterministic_sink_fallback(
    sandbox: StagingFileSandbox,
    merged_rules: Sequence[Mapping[str, Any]],
    *,
    target_files: Sequence[str] | None = None,
    existing_channel_a: Sequence[NormalizedFinding] = (),
    max_candidates: int = 10,
    max_per_file: int = DEFAULT_MAX_PER_FILE,
    timeout_seconds: float = MAX_FALLBACK_TIMEOUT_SECONDS,
) -> FallbackScanResult:
    """Run 0-Token Channel B Sink scan strictly over authorized model_accessible_files."""
    sink_rules = extract_sink_rules(merged_rules)
    if not sink_rules or max_candidates < 1:
        return FallbackScanResult([], 0, False, False)

    # Build Channel A suppression index without modifying Channel A's 5-tuple dedup findings
    a_keys: set[tuple[str, int, str]] = set()
    for f in existing_channel_a:
        if f.sink_rule:
            a_keys.add((f.sink_file, f.sink_line, f.sink_rule))
        a_keys.add((f.sink_file, f.sink_line, f.rule_name))

    raw_candidate_files = (
        [f for f in target_files if f in sandbox.accessible_files]
        if target_files is not None
        else list(sandbox.sorted_files)
    )
    # Scan high-surface paths first so 2 MiB / 500-file limits never starve web/server/client files
    candidate_files = tuple(
        sorted(
            raw_candidate_files,
            key=lambda p: (
                2
                if _is_low_priority_path(p)
                else (0 if (_tokenize_path(p) & _HIGH_SURFACE_PATH_TOKENS) else 1),
                _normalize_posix_rel(p),
            ),
        )
    )

    deadline = time.monotonic() + timeout_seconds
    attempted_files = 0
    scanned_bytes = 0
    scan_limit_hit = False
    raw_hits: list[_RawFallbackHit] = []

    for rel in candidate_files:
        if attempted_files >= MAX_FALLBACK_SCAN_FILES or scanned_bytes >= MAX_FALLBACK_SCAN_BYTES:
            scan_limit_hit = True
            break
        attempted_files += 1
        remaining_bytes = MAX_FALLBACK_SCAN_BYTES - scanned_bytes
        try:
            StagingFileSandbox.check_deadline(deadline)
            _, text, nbytes = sandbox.read_text(
                rel,
                deadline=deadline,
                max_remaining_scan_bytes=remaining_bytes,
            )
        except SandboxAccessError as exc:
            if exc.status_code in {"TIMEOUT", "SCAN_BUDGET_EXCEEDED"}:
                scan_limit_hit = True
                break
            continue

        scanned_bytes += nbytes
        surface_rank = _compute_surface_rank(rel, text.lower())

        try:
            if rel.endswith(".py"):
                raw_hits.extend(
                    _scan_python_file(
                        rel,
                        text,
                        sink_rules,
                        surface_rank=surface_rank,
                        deadline=deadline,
                    )
                )
            elif is_jsts_path(rel):
                raw_hits.extend(
                    _scan_jsts_file(
                        rel,
                        text,
                        sink_rules,
                        surface_rank=surface_rank,
                        deadline=deadline,
                    )
                )
        except SandboxAccessError as exc:
            if exc.status_code == "TIMEOUT":
                scan_limit_hit = True
                break

    # Deduplicate against Channel A and within Channel B by (sink_file, sink_line, fsig)
    seen_b: set[tuple[str, int, str]] = set()
    deduped: list[_RawFallbackHit] = []
    for hit in raw_hits:
        key = (hit.rel_path, hit.line, hit.rule.fsig)
        if key in a_keys or key in seen_b:
            continue
        seen_b.add(key)
        deduped.append(hit)

    def _sort_key(hit: _RawFallbackHit) -> tuple[int, int, int, str, int, str]:
        return (
            hit.surface_rank,
            hit.risk_tier,
            _cwe_rank(hit.rule.cwe_tag),
            _normalize_posix_rel(hit.rel_path),
            hit.line,
            hit.rule.fsig,
        )

    prod_pool = sorted((h for h in deduped if h.surface_rank < 2), key=_sort_key)
    low_pool = sorted((h for h in deduped if h.surface_rank == 2), key=_sort_key)

    total_before_cap = len(deduped)
    truncated = total_before_cap > max_candidates

    # Layered diversity selection: exhaust production pool (Pass 1 + Pass 2) first.
    selected = _select_with_per_file_diversity(
        prod_pool, max_candidates, max_per_file=max(1, max_per_file)
    )
    if len(selected) < max_candidates and low_pool:
        selected.extend(
            _select_with_per_file_diversity(
                low_pool,
                max_candidates - len(selected),
                max_per_file=max(1, max_per_file),
            )
        )

    findings: list[NormalizedFinding] = []
    for hit in selected:
        fid = compute_finding_id(hit.rel_path, hit.enclosing, hit.rel_path, hit.line, hit.rule.fsig)
        findings.append(
            NormalizedFinding(
                finding_id=fid,
                cwe_tag=hit.rule.cwe_tag,
                rule_name=hit.rule.fsig,
                sink_rule=hit.rule.fsig,
                checker_id=FALLBACK_CHECKER_ID,
                entrypoint_file=hit.rel_path,
                entrypoint_func=hit.enclosing,
                entrypoint_attr=FALLBACK_ENTRYPOINT_ATTR,
                sink_file=hit.rel_path,
                sink_line=hit.line,
                hops=[
                    TraceHop(
                        role="SINK",
                        file_path=hit.rel_path,
                        start_line=hit.line,
                        end_line=hit.line,
                        snippet=hit.snippet or hit.rule.fsig,
                    )
                ],
                duplicate_count=1,
            )
        )

    return FallbackScanResult(
        findings=findings,
        total_matched_before_cap=total_before_cap,
        truncated_by_cap=truncated,
        scan_limit_hit=scan_limit_hit,
    )
