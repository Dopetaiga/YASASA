"""Deterministic source-anchor verifier for Stage 0 rule_overlay_v1 rules."""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from .schemas import RuleOverlay, RuleOverlaySubmission


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


@dataclass(frozen=True, slots=True)
class OverlayVerificationResult:
    passed: bool
    failures: tuple[str, ...]
    checked_count: int


class RuleOverlayVerifier:
    """Verify every overlay rule's anchor_file:anchor_line and symbol/quote against source."""

    def __init__(self, *, line_tolerance: int = 2) -> None:
        if line_tolerance < 0:
            raise ValueError("line_tolerance must be non-negative")
        self.line_tolerance = line_tolerance

    def _matches_window(self, lines: list[str], anchor_line: int, quote: str) -> bool:
        target = quote.strip()
        if not target:
            return False
        lo = max(1, anchor_line - self.line_tolerance)
        hi = min(len(lines), anchor_line + self.line_tolerance)
        window = "\n".join(lines[lo - 1 : hi])
        if target in window:
            return True
        norm_target = _normalize_ws(target)
        norm_window = _normalize_ws(window)
        return bool(norm_target and norm_target in norm_window)

    def _load_lines(
        self,
        raw_path: str,
        *,
        root_dir: Path,
        allowed_files: Collection[str],
        cache: dict[str, list[str]],
    ) -> tuple[list[str] | None, str | None]:
        from ..tools.sandbox import (
            MAX_SINGLE_FILE_BYTES,
            SandboxAccessError,
            normalize_relative_posix,
            safe_read_file_bytes,
        )

        try:
            norm_path = normalize_relative_posix(raw_path)
            if norm_path not in cache:
                raw = safe_read_file_bytes(
                    root_dir,
                    norm_path,
                    allowed_files=allowed_files,
                    max_bytes=MAX_SINGLE_FILE_BYTES,
                    reject_binary=True,
                )
                cache[norm_path] = raw.decode("utf-8", errors="replace").splitlines()
            return cache[norm_path], None
        except SandboxAccessError as exc:
            return None, f"{exc.status_code}: {exc}"

    def verify(
        self,
        overlay: RuleOverlay | RuleOverlaySubmission,
        *,
        root_dir: Path,
        allowed_files: Collection[str],
    ) -> OverlayVerificationResult:
        """Verify all source anchors and entrypoint file paths inside root_dir."""
        allowed_set = frozenset(allowed_files)
        file_cache: dict[str, list[str]] = {}
        failures: list[str] = []
        checked = 0

        entries: list[tuple[str, str, int, str, str | None]] = []
        for idx, s in enumerate(overlay.sources):
            entries.append(
                (f"sources[{idx}]", s.anchor_file, s.anchor_line, s.anchor_symbol_or_quote, None)
            )
        for idx, k in enumerate(overlay.sinks):
            entries.append(
                (f"sinks[{idx}]", k.anchor_file, k.anchor_line, k.anchor_symbol_or_quote, None)
            )
        for idx, san in enumerate(overlay.sanitizers):
            entries.append(
                (
                    f"sanitizers[{idx}]",
                    san.anchor_file,
                    san.anchor_line,
                    san.anchor_symbol_or_quote,
                    None,
                )
            )
        for idx, ep in enumerate(overlay.entrypoints):
            entries.append(
                (
                    f"entrypoints[{idx}]",
                    ep.anchor_file,
                    ep.anchor_line,
                    ep.anchor_symbol_or_quote,
                    ep.file_path,
                )
            )

        for label, anchor_file, anchor_line, quote, extra_file in entries:
            checked += 1
            if extra_file is not None:
                from ..tools.sandbox import SandboxAccessError, normalize_relative_posix

                try:
                    ep_norm = normalize_relative_posix(extra_file)
                    if ep_norm not in allowed_set:
                        failures.append(f"{label}: file_path is outside model_accessible_files")
                        continue
                except SandboxAccessError as exc:
                    failures.append(f"{label}: file_path {exc.status_code}: {exc}")
                    continue

            lines, err = self._load_lines(
                anchor_file,
                root_dir=root_dir,
                allowed_files=allowed_set,
                cache=file_cache,
            )
            if err is not None or lines is None:
                failures.append(f"{label}: {err or 'unreadable anchor_file'}")
                continue

            total = len(lines)
            if anchor_line < 1 or anchor_line > total:
                failures.append(
                    f"{label}: anchor_line {anchor_line} exceeds file length ({total} lines)"
                )
                continue

            if not self._matches_window(lines, anchor_line, quote):
                failures.append(
                    f"{label}: anchor_symbol_or_quote not found within "
                    f"{anchor_file}:{anchor_line} (±{self.line_tolerance} lines)"
                )

        return OverlayVerificationResult(
            passed=not failures,
            failures=tuple(failures),
            checked_count=checked,
        )
