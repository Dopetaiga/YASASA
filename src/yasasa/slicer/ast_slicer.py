"""Python AST minimal context slicer with guard preservation, budget control, and fallback."""

from __future__ import annotations

import ast
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..jsts_lexer import (
    JsBlock,
    collect_jsts_guard_lines,
    collect_jsts_import_lines,
    is_jsts_path,
    scan_jsts_blocks,
)
from ..models import ContextSlice, NormalizedFinding, TraceHop
from ..tools.sandbox import MAX_SINGLE_FILE_BYTES, SandboxAccessError, safe_read_file_bytes

_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_CONTROL_NODES = (
    ast.If,
    ast.Try,
    ast.TryStar,
    ast.With,
    ast.AsyncWith,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Match,
)


@dataclass
class _ExtractedFrame:
    file_path: str
    scope_key: str
    priority: int
    order_index: int
    header: str
    body_lines: list[str]

    def render(self) -> str:
        if not self.body_lines:
            return self.header
        return f"{self.header}\n" + "\n".join(self.body_lines)


def _format_numbered_lines(lines: list[str], line_numbers: list[int]) -> list[str]:
    """Render selected 1-based line numbers with explicit omission range annotations."""
    if not line_numbers:
        return []
    total = len(lines)
    valid = sorted({ln for ln in line_numbers if 1 <= ln <= total})
    if not valid:
        return []

    out: list[str] = []
    prev: int | None = None
    for ln in valid:
        if prev is not None and ln > prev + 1:
            out.append(f"# ... omitted lines {prev + 1}-{ln - 1} ...")
        out.append(f"L{ln:04d}: {lines[ln - 1]}")
        prev = ln
    return out


def _collect_import_lines(tree: ast.Module) -> list[int]:
    imp_lines: list[int] = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            start = node.lineno
            end = node.end_lineno or start
            imp_lines.extend(range(start, end + 1))
    return imp_lines


def _node_start_with_decorators(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    if node.decorator_list:
        return min(d.lineno for d in node.decorator_list)
    return node.lineno


def _find_enclosing_function(
    tree: ast.Module,
    target_line: int,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef | None, ast.ClassDef | None]:
    """Find innermost FunctionDef/AsyncFunctionDef covering target_line, plus enclosing class."""
    best_func: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    best_class: ast.ClassDef | None = None
    best_span: int | None = None

    def _visit(node: ast.AST, current_class: ast.ClassDef | None) -> None:
        nonlocal best_func, best_class, best_span
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                c_start = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                c_end = child.end_lineno or child.lineno
                if c_start <= target_line <= c_end:
                    _visit(child, child)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                f_start = _node_start_with_decorators(child)
                f_end = child.end_lineno or child.lineno
                if f_start <= target_line <= f_end:
                    span = f_end - f_start
                    if best_span is None or span <= best_span:
                        best_func = child
                        best_class = current_class
                        best_span = span
                    _visit(child, current_class)
            else:
                _visit(child, current_class)

    _visit(tree, None)
    return best_func, best_class


def _collect_guard_header_lines(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    hop_lines: set[int],
) -> set[int]:
    """Collect control-flow guard header lines wrapping any hop line inside func_node."""
    guard_lines: set[int] = set()

    for node in ast.walk(func_node):
        if not isinstance(node, _CONTROL_NODES):
            continue
        n_start = node.lineno
        n_end = node.end_lineno or n_start
        if not any(n_start <= hl <= n_end for hl in hop_lines):
            continue

        guard_lines.add(n_start)
        if isinstance(node, ast.If):
            # Include multi-line condition header up to first body statement
            if node.body:
                first_body = node.body[0].lineno
                for ln in range(n_start, first_body):
                    guard_lines.add(ln)
            # Include elif / else headers
            if node.orelse:
                if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
                    guard_lines.add(node.orelse[0].lineno)
                else:
                    else_hint = node.orelse[0].lineno - 1
                    if else_hint > n_start:
                        guard_lines.add(else_hint)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            for handler in node.handlers:
                guard_lines.add(handler.lineno)
            if node.finalbody:
                fin_hint = node.finalbody[0].lineno - 1
                if fin_hint > n_start:
                    guard_lines.add(fin_hint)
        elif isinstance(node, ast.Match):
            for case in node.cases:
                if case.body:
                    case_start = case.pattern.lineno
                    guard_lines.add(case_start)
    return guard_lines


def _collect_taint_var_lines(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    hop_snippets: list[str],
) -> set[int]:
    """Collect assignment/call lines inside func_node referencing identifiers from hop snippets."""
    keywords = {
        "def",
        "async",
        "return",
        "if",
        "else",
        "elif",
        "for",
        "in",
        "with",
        "as",
        "try",
        "except",
        "import",
        "from",
        "None",
        "True",
        "False",
        "self",
        "cls",
    }
    idents = {
        tok
        for snippet in hop_snippets
        for tok in _IDENT_RE.findall(snippet)
        if tok not in keywords and len(tok) >= 2
    }
    if not idents:
        return set()

    matched: set[int] = set()
    for node in ast.walk(func_node):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Call)):
            referenced = {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}
            if referenced & idents:
                start = node.lineno
                end = node.end_lineno or start
                for ln in range(start, min(end + 1, start + 3)):
                    matched.add(ln)
    return matched


class AstContextSlicer:
    """Extract minimal readable Python source slices around static taint hops."""

    def __init__(
        self,
        *,
        max_chars: int = 12_000,
        max_func_lines: int = 120,
        module_window: int = 15,
        fallback_window: int = 15,
        hop_window: int = 6,
    ) -> None:
        if max_chars <= 0 or max_chars > 12_000:
            raise ValueError("max_chars must be within (0, 12000]")
        self.max_chars = max_chars
        self.max_func_lines = max_func_lines
        self.module_window = module_window
        self.fallback_window = fallback_window
        self.hop_window = hop_window

    def _safe_resolve_file(
        self,
        rel_path: str,
        *,
        root_dir: Path,
        allowed_files: set[str] | None,
    ) -> tuple[Path | None, str | None]:
        cleaned = rel_path.strip().replace("\\", "/")
        if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
            return None, f"Rejected out-of-root path: {rel_path}"
        if allowed_files is not None and cleaned not in allowed_files:
            return None, f"Rejected file outside allowed manifest: {cleaned}"
        resolved_root = root_dir.resolve()
        candidate = (resolved_root / cleaned).resolve(strict=False)
        if not candidate.is_relative_to(resolved_root):
            return None, f"Rejected path escaping root_dir: {rel_path}"
        if not candidate.is_file():
            return None, f"File not found in root_dir: {cleaned}"
        return candidate, None

    def _extract_jsts_frames(
        self,
        *,
        rel_path: str,
        raw_bytes: bytes,
        indexed_hops: list[tuple[int, TraceHop]],
        total_hops: int,
        notes: list[str],
    ) -> tuple[list[_ExtractedFrame], Literal["ast", "line_window"]]:
        def _priority_for_indices(indices: list[int]) -> int:
            best = 10_000
            for idx in indices:
                if idx == 0:
                    best = min(best, 0)
                elif idx == total_hops - 1:
                    best = min(best, 1)
                else:
                    dist_edge = min(idx, (total_hops - 1) - idx)
                    best = min(best, 10 + dist_edge)
            return best

        try:
            source_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            notes.append(f"fallback_mode=line_window: UnicodeDecodeError in {rel_path}: {exc}")
            source_text = raw_bytes.decode("utf-8", errors="replace")
            lines = source_text.splitlines()
            total_lines = len(lines)
            line_set: set[int] = set()
            indices = [idx for idx, _ in indexed_hops]
            for _, hop in indexed_hops:
                lo = max(1, hop.start_line - self.fallback_window)
                hi = min(total_lines, hop.end_line + self.fallback_window)
                line_set.update(range(lo, hi + 1))
            return [
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::__fallback__",
                    priority=_priority_for_indices(indices),
                    order_index=min(indices),
                    header=f"### {rel_path} [line_window fallback]",
                    body_lines=_format_numbered_lines(lines, sorted(line_set)),
                )
            ], "line_window"

        lines = source_text.splitlines()
        total_lines = len(lines)
        blocks, balanced = scan_jsts_blocks(source_text)
        if not balanced:
            notes.append(
                f"fallback_mode=line_window: Unbalanced JS/TS braces or literal in {rel_path}"
            )
            line_set = set()
            indices = [idx for idx, _ in indexed_hops]
            for _, hop in indexed_hops:
                lo = max(1, hop.start_line - self.fallback_window)
                hi = min(total_lines, hop.end_line + self.fallback_window)
                line_set.update(range(lo, hi + 1))
            return [
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::__fallback__",
                    priority=_priority_for_indices(indices),
                    order_index=min(indices),
                    header=f"### {rel_path} [line_window fallback]",
                    body_lines=_format_numbered_lines(lines, sorted(line_set)),
                )
            ], "line_window"

        import_lines = collect_jsts_import_lines(lines)
        func_blocks = [
            b for b in blocks if b.kind in {"function", "async function", "arrow", "method"}
        ]

        block_groups: dict[tuple[int, int], tuple[JsBlock, list[tuple[int, TraceHop]]]] = {}
        module_hops: list[tuple[int, TraceHop]] = []
        for idx, hop in indexed_hops:
            enclosing = [b for b in func_blocks if b.start_line <= hop.start_line <= b.end_line]
            if not enclosing:
                module_hops.append((idx, hop))
                continue
            innermost = min(enclosing, key=lambda b: (b.end_line - b.start_line, -b.depth))
            key = (innermost.start_line, innermost.end_line)
            if key not in block_groups:
                block_groups[key] = (innermost, [])
            block_groups[key][1].append((idx, hop))

        frames: list[_ExtractedFrame] = []
        imports_emitted = False
        if import_lines:
            all_indices = [idx for idx, _ in indexed_hops]
            frames.append(
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::__imports__",
                    priority=5 if _priority_for_indices(all_indices) <= 1 else 25,
                    order_index=min(all_indices),
                    header=f"### {rel_path} [imports]",
                    body_lines=_format_numbered_lines(lines, import_lines),
                )
            )
            imports_emitted = True

        ordered_blocks = sorted(
            block_groups.values(),
            key=lambda item: min(idx for idx, _ in item[1]),
        )
        for blk, group_hops in ordered_blocks:
            indices = [idx for idx, _ in group_hops]
            f_start = max(1, blk.start_line)
            f_end = min(total_lines, blk.end_line)
            func_len = f_end - f_start + 1
            selected: set[int] = set()
            if func_len <= self.max_func_lines:
                selected.update(range(f_start, f_end + 1))
            else:
                selected.update(range(f_start, min(f_start + 3, f_end + 1)))
                hop_line_set = {
                    ln for _, h in group_hops for ln in range(h.start_line, h.end_line + 1)
                }
                selected.update(collect_jsts_guard_lines(lines, f_start, f_end, hop_line_set))
                for _, h in group_hops:
                    lo = max(f_start, h.start_line - self.hop_window)
                    hi = min(f_end, h.end_line + self.hop_window)
                    selected.update(range(lo, hi + 1))
            suffix = " (trimmed)" if func_len > self.max_func_lines else ""
            frames.append(
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::{blk.name}@{f_start}",
                    priority=_priority_for_indices(indices),
                    order_index=min(indices),
                    header=f"### {rel_path} [{blk.kind} {blk.name} L{f_start}-L{f_end}{suffix}]",
                    body_lines=_format_numbered_lines(lines, sorted(selected)),
                )
            )

        if module_hops:
            indices = [idx for idx, _ in module_hops]
            mod_lines: set[int] = set()
            for _, h in module_hops:
                lo = max(1, h.start_line - self.module_window)
                hi = min(total_lines, h.end_line + self.module_window)
                mod_lines.update(range(lo, hi + 1))
            if not imports_emitted and import_lines:
                mod_lines.update(import_lines)
            frames.append(
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::<module>",
                    priority=_priority_for_indices(indices),
                    order_index=min(indices),
                    header=f"### {rel_path} [<module> top-level]",
                    body_lines=_format_numbered_lines(lines, sorted(mod_lines)),
                )
            )

        return frames, "ast"

    def _extract_file_frames(
        self,
        *,
        rel_path: str,
        raw_bytes: bytes,
        indexed_hops: list[tuple[int, TraceHop]],
        total_hops: int,
        notes: list[str],
    ) -> tuple[list[_ExtractedFrame], Literal["ast", "line_window"]]:
        if is_jsts_path(rel_path):
            return self._extract_jsts_frames(
                rel_path=rel_path,
                raw_bytes=raw_bytes,
                indexed_hops=indexed_hops,
                total_hops=total_hops,
                notes=notes,
            )
        fallback_reason: str | None = None
        source_text: str | None = None
        tree: ast.Module | None = None

        try:
            source_text = raw_bytes.decode("utf-8")
            tree = ast.parse(source_text, filename=rel_path)
        except UnicodeDecodeError as exc:
            fallback_reason = f"UnicodeDecodeError in {rel_path}: {exc}"
            source_text = raw_bytes.decode("utf-8", errors="replace")
        except SyntaxError as exc:
            fallback_reason = f"SyntaxError in {rel_path} (line {exc.lineno}): {exc.msg}"

        assert source_text is not None
        lines = source_text.splitlines()
        total_lines = len(lines)

        def _priority_for_indices(indices: list[int]) -> int:
            # Lower number = higher priority: Source (0) and Sink (last) first, then adjacent
            best = 10_000
            for idx in indices:
                if idx == 0:
                    best = min(best, 0)
                elif idx == total_hops - 1:
                    best = min(best, 1)
                else:
                    dist_edge = min(idx, (total_hops - 1) - idx)
                    best = min(best, 10 + dist_edge)
            return best

        if tree is None:
            assert fallback_reason is not None
            notes.append(f"fallback_mode=line_window: {fallback_reason}")
            line_set: set[int] = set()
            indices = [idx for idx, _ in indexed_hops]
            for _, hop in indexed_hops:
                lo = max(1, hop.start_line - self.fallback_window)
                hi = min(total_lines, hop.end_line + self.fallback_window)
                line_set.update(range(lo, hi + 1))
            frame = _ExtractedFrame(
                file_path=rel_path,
                scope_key=f"{rel_path}::__fallback__",
                priority=_priority_for_indices(indices),
                order_index=min(indices),
                header=f"### {rel_path} [line_window fallback]",
                body_lines=_format_numbered_lines(lines, sorted(line_set)),
            )
            return [frame], "line_window"

        # Group hops by enclosing function or module top-level
        import_lines = _collect_import_lines(tree)
        func_groups: dict[
            int,
            tuple[
                ast.FunctionDef | ast.AsyncFunctionDef,
                ast.ClassDef | None,
                list[tuple[int, TraceHop]],
            ],
        ] = {}
        module_hops: list[tuple[int, TraceHop]] = []

        for idx, hop in indexed_hops:
            func, cls = _find_enclosing_function(tree, hop.start_line)
            if func is None:
                module_hops.append((idx, hop))
            else:
                key = id(func)
                if key not in func_groups:
                    func_groups[key] = (func, cls, [])
                func_groups[key][2].append((idx, hop))

        frames: list[_ExtractedFrame] = []
        imports_emitted = False

        if import_lines:
            all_indices = [idx for idx, _ in indexed_hops]
            imp_rendered = _format_numbered_lines(lines, import_lines)
            frames.append(
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::__imports__",
                    priority=5 if _priority_for_indices(all_indices) <= 1 else 25,
                    order_index=min(all_indices),
                    header=f"### {rel_path} [imports]",
                    body_lines=imp_rendered,
                )
            )
            imports_emitted = True

        # Emit function/method frames
        ordered_funcs = sorted(
            func_groups.values(),
            key=lambda item: min(idx for idx, _ in item[2]),
        )
        for func, cls, group_hops in ordered_funcs:
            indices = [idx for idx, _ in group_hops]
            f_start = _node_start_with_decorators(func)
            f_end = min(total_lines, func.end_lineno or func.lineno)
            func_len = f_end - f_start + 1

            selected: set[int] = set()
            if cls is not None:
                selected.add(cls.lineno)

            if func_len <= self.max_func_lines:
                selected.update(range(f_start, f_end + 1))
            else:
                # Keep decorators + def/async def signature lines
                first_body_line = func.body[0].lineno if func.body else func.lineno + 1
                selected.update(range(f_start, min(first_body_line, f_end + 1)))

                hop_line_set = {
                    ln for _, h in group_hops for ln in range(h.start_line, h.end_line + 1)
                }
                # Enclosing control-flow guards
                selected.update(_collect_guard_header_lines(func, hop_line_set))
                # Variable assignment / call clues inside same function
                selected.update(_collect_taint_var_lines(func, [h.snippet for _, h in group_hops]))
                # Window around every hop
                for _, h in group_hops:
                    lo = max(f_start, h.start_line - self.hop_window)
                    hi = min(f_end, h.end_line + self.hop_window)
                    selected.update(range(lo, hi + 1))

            qualname = f"{cls.name}.{func.name}" if cls is not None else func.name
            kind = "async def" if isinstance(func, ast.AsyncFunctionDef) else "def"
            suffix = " (trimmed)" if func_len > self.max_func_lines else ""
            frames.append(
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::{qualname}@{f_start}",
                    priority=_priority_for_indices(indices),
                    order_index=min(indices),
                    header=f"### {rel_path} [{kind} {qualname} L{f_start}-L{f_end}{suffix}]",
                    body_lines=_format_numbered_lines(lines, sorted(selected)),
                )
            )

        if module_hops:
            indices = [idx for idx, _ in module_hops]
            mod_lines: set[int] = set()
            for _, h in module_hops:
                lo = max(1, h.start_line - self.module_window)
                hi = min(total_lines, h.end_line + self.module_window)
                mod_lines.update(range(lo, hi + 1))
            if not imports_emitted and import_lines:
                mod_lines.update(import_lines)
            frames.append(
                _ExtractedFrame(
                    file_path=rel_path,
                    scope_key=f"{rel_path}::<module>",
                    priority=_priority_for_indices(indices),
                    order_index=min(indices),
                    header=f"### {rel_path} [<module> top-level]",
                    body_lines=_format_numbered_lines(lines, sorted(mod_lines)),
                )
            )

        return frames, "ast"

    def _fit_to_budget(
        self, frames: list[_ExtractedFrame], notes: list[str]
    ) -> tuple[list[str], bool, int, int]:
        if not frames:
            return [], False, 0, 0

        rendered_all = [frame.render() for frame in frames]
        raw_joined = "\n\n".join(rendered_all)
        raw_chars = len(raw_joined)
        if raw_chars <= self.max_chars:
            return rendered_all, False, raw_chars, raw_chars

        # Prioritize Source (0), Sink (1), then imports / adjacent frames
        prioritized = sorted(frames, key=lambda f: (f.priority, f.order_index))
        selected: list[_ExtractedFrame] = []
        used_chars = 0
        sep_len = 2  # "\n\n"

        for frame in prioritized:
            text = frame.render()
            extra = len(text) + (sep_len if selected else 0)
            if used_chars + extra <= self.max_chars:
                selected.append(frame)
                used_chars += extra
            elif frame.priority <= 1 and used_chars < self.max_chars:
                # Guarantee Source/Sink representation even when exceeding remaining budget
                avail = self.max_chars - used_chars - (sep_len if selected else 0)
                marker = "\n# ... truncated by char budget ..."
                if avail > len(marker) + len(frame.header) + 1:
                    clipped_text = text[: avail - len(marker)].rstrip() + marker
                    selected.append(
                        _ExtractedFrame(
                            file_path=frame.file_path,
                            scope_key=frame.scope_key,
                            priority=frame.priority,
                            order_index=frame.order_index,
                            header=clipped_text,
                            body_lines=[],
                        )
                    )
                    used_chars += len(clipped_text) + (sep_len if len(selected) > 1 else 0)

        # Re-order selected frames in original trace order for readability
        selected.sort(key=lambda f: (f.order_index, f.priority))
        final_blocks = [f.render() for f in selected]
        joined = "\n\n".join(final_blocks)

        # Hard safety cap guaranteeing <= self.max_chars
        if len(joined) > self.max_chars:
            marker = "\n# ... truncated by char budget ..."
            keep = max(0, self.max_chars - len(marker))
            joined = joined[:keep] + marker if keep > 0 else joined[: self.max_chars]
            final_blocks = [joined]

        omitted_count = max(0, len(frames) - len(selected))
        notes.append(
            f"Budget truncated slice from {raw_chars} to {len(joined)} chars "
            f"(limit={self.max_chars}, omitted_frames={omitted_count})"
        )
        return final_blocks, True, raw_chars, len(joined)

    def slice_finding(
        self,
        finding: NormalizedFinding,
        *,
        root_dir: Path,
        allowed_files: set[str] | None = None,
    ) -> ContextSlice:
        """Build a minimal, budgeted ContextSlice for a NormalizedFinding."""
        hops = list(finding.hops)
        if not hops:
            hops = [
                TraceHop(
                    file_path=finding.sink_file,
                    start_line=finding.sink_line,
                    end_line=finding.sink_line,
                    snippet="",
                    role="SINK",
                )
            ]

        hops_by_file: dict[str, list[tuple[int, TraceHop]]] = {}
        for idx, hop in enumerate(hops):
            hops_by_file.setdefault(hop.file_path, []).append((idx, hop))

        notes: list[str] = []
        all_frames: list[_ExtractedFrame] = []
        files_included: list[str] = []
        overall_mode: Literal["ast", "line_window"] = "ast"

        for rel_path, indexed_hops in hops_by_file.items():
            try:
                raw_bytes = safe_read_file_bytes(
                    root_dir,
                    rel_path,
                    allowed_files=allowed_files,
                    max_bytes=MAX_SINGLE_FILE_BYTES,
                    reject_binary=False,
                )
            except SandboxAccessError as exc:
                notes.append(f"Rejected out-of-root or unauthorized file ({exc.status_code})")
                continue
            file_frames, mode = self._extract_file_frames(
                rel_path=rel_path,
                raw_bytes=raw_bytes,
                indexed_hops=indexed_hops,
                total_hops=len(hops),
                notes=notes,
            )
            if mode == "line_window":
                overall_mode = "line_window"
            if file_frames:
                files_included.append(rel_path)
                all_frames.extend(file_frames)

        snippet_blocks, truncated, raw_chars, char_count = self._fit_to_budget(all_frames, notes)
        estimated_tokens = math.ceil(char_count / 4) if char_count > 0 else 0
        compression_ratio = round(char_count / raw_chars, 4) if raw_chars > 0 else 0.0

        return ContextSlice(
            finding_id=finding.finding_id,
            files_included=sorted(dict.fromkeys(files_included)),
            char_count=char_count,
            estimated_tokens=estimated_tokens,
            truncated=truncated,
            compression_ratio=compression_ratio,
            fallback_mode=overall_mode,
            notes=notes,
            snippet_blocks=snippet_blocks,
        )
