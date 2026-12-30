"""Deterministic source-anchored evidence citation verifier (anti-hallucination guard)."""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..models import EvidenceCitation
from ..security import REDACTED_TOKEN, Redactor
from ..tools.sandbox import (
    MAX_SINGLE_FILE_BYTES,
    SandboxAccessError,
    normalize_relative_posix,
    safe_read_file_bytes,
)

VERIFIER_VERSION = "verifier_v2"
HOLLOW_REDACTED_MIN_CHARS = 8

_HARD_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {"", "placeholder", "tbd", "todo", "pending", "待定", "占位"}
)
_EMPTYISH_WORDS: frozenset[str] = frozenset({"n/a", "na", "none", "null", "unknown", "无"})
_ANCHORED_STUB_PHRASE_RE = re.compile(
    r"^(?:placeholder|tbd|todo|to be determined)"
    r"(?:\s+(?:text|summary|remediation|value|here|content))?$"
)
_SEMANTIC_CHAR_RE = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")
_DEFAULT_REDACTOR = Redactor(())


def _normalize_stub_token(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text).strip().lower()
    return re.sub(r"^[\W_]+|[\W_]+$", "", collapsed)


def _semantic_char_count(text: str) -> int:
    return len(_SEMANTIC_CHAR_RE.findall(text))


def _is_hollow_redacted_quote(quote: str) -> bool:
    """Apply < 8 effective-char guard ONLY when quote actually contains [REDACTED]."""
    if REDACTED_TOKEN not in quote:
        return False
    stripped = quote.replace(REDACTED_TOKEN, "")
    return _semantic_char_count(stripped) < HOLLOW_REDACTED_MIN_CHARS


def check_verdict_substance(
    falsification_summary: str,
    remediation_suggestion: str,
    *,
    status: str,
) -> list[str]:
    """Lightweight two-tier anti-placeholder guard without rigid length cutoffs."""
    failures: list[str] = []

    sum_norm = _normalize_stub_token(falsification_summary)
    if (
        sum_norm in _HARD_PLACEHOLDER_WORDS
        or sum_norm in _EMPTYISH_WORDS
        or _ANCHORED_STUB_PHRASE_RE.match(sum_norm)
        or _semantic_char_count(falsification_summary) < 4
    ):
        failures.append("falsification_summary rejected as placeholder or non-substantive stub")

    rem_norm = _normalize_stub_token(remediation_suggestion)
    is_hard_stub = rem_norm in _HARD_PLACEHOLDER_WORDS or bool(
        _ANCHORED_STUB_PHRASE_RE.match(rem_norm)
    )
    if is_hard_stub:
        failures.append("remediation_suggestion rejected as placeholder stub")
    elif status != "FALSE_POSITIVE" and (
        rem_norm in _EMPTYISH_WORDS or _semantic_char_count(remediation_suggestion) < 4
    ):
        failures.append(
            "remediation_suggestion rejected as empty or non-substantive stub for active verdict"
        )

    return failures


@dataclass(frozen=True, slots=True)
class VerificationResult:
    passed: bool
    citations: list[EvidenceCitation]
    failures: list[str]
    hallucination_rejected: bool
    hollow_redacted: bool = False


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


class EvidenceVerifier:
    """Verify that cited file paths, 1-based line ranges, and symbols/quotes exist in source."""

    def __init__(
        self,
        *,
        line_tolerance: int = 2,
        redact_text: Callable[[str], str] | None = None,
    ) -> None:
        if line_tolerance < 0:
            raise ValueError("line_tolerance must be non-negative")
        self.line_tolerance = line_tolerance
        self._redact_text = redact_text

    def _resolve_file(
        self,
        rel_path: str,
        *,
        root_dir: Path,
        allowed_files: set[str] | None,
    ) -> tuple[Path | None, str | None]:
        cleaned = rel_path.strip().replace("\\", "/")
        if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
            return None, f"Invalid or out-of-root citation path: '{rel_path}'"
        if allowed_files is not None and cleaned not in allowed_files:
            return None, f"Cited file '{cleaned}' is not in the scanned staging manifest"
        resolved_root = root_dir.resolve()
        candidate = (resolved_root / cleaned).resolve(strict=False)
        if not candidate.is_relative_to(resolved_root):
            return None, f"Cited path '{rel_path}' escapes root directory"
        if not candidate.is_file():
            return None, f"Cited file does not exist: '{cleaned}'"
        return candidate, None

    def _check_window(
        self,
        lines: list[str],
        start_line: int,
        end_line: int,
        quote: str,
        *,
        redact_text: Callable[[str], str],
        fallback_redact_text: Callable[[str], str] | None = None,
    ) -> tuple[bool, bool]:
        """Return (matched, hollow_redacted). Tries raw window first, then redacted window."""
        target = quote.strip()
        if not target:
            return False, False

        lo = max(1, start_line - self.line_tolerance)
        hi = min(len(lines), end_line + self.line_tolerance)
        raw_window = "\n".join(lines[lo - 1 : hi])

        def _contains(haystack: str) -> bool:
            if target in haystack:
                return True
            norm_target = _normalize_ws(target)
            norm_haystack = _normalize_ws(haystack)
            return bool(norm_target and norm_target in norm_haystack)

        if _contains(raw_window):
            return True, False

        # Retry against redacted window view only when redaction actually changed the window.
        # Hollow-evidence guard applies ONLY on this redacted-view branch so literal [REDACTED]
        # comments in unredacted source files are never falsely downgraded.
        # RedactionError propagates Fail-Closed immediately.
        redacted_window = redact_text(raw_window)
        if redacted_window != raw_window and _contains(redacted_window):
            if _is_hollow_redacted_quote(target):
                return False, True
            return True, False

        # Fallback: structured verdict JSON (submit_verdict) is redacted with file_path=None
        # to stay Fail-Closed, so a valid code quote can carry [REDACTED] on token-named vars
        # even when the file-aware window leaves them untouched.
        if fallback_redact_text is not None:
            strict_window = fallback_redact_text(raw_window)
            if (
                strict_window != raw_window
                and strict_window != redacted_window
                and _contains(strict_window)
            ):
                if _is_hollow_redacted_quote(target):
                    return False, True
                return True, False

        return False, False

    def verify(
        self,
        citations: Sequence[EvidenceCitation],
        *,
        root_dir: Path,
        allowed_files: Collection[str] | None = None,
        require_non_empty: bool = False,
        redact_text: Callable[[str], str] | None = None,
        redact_file_text: Callable[[str, str], str] | None = None,
    ) -> VerificationResult:
        """Deterministically check all citations against real (or redacted-view) source files."""
        if not citations:
            if require_non_empty:
                return VerificationResult(
                    passed=False,
                    citations=[],
                    failures=["HIGH_CONFIDENCE verdict must include at least one source citation"],
                    hallucination_rejected=True,
                )
            return VerificationResult(
                passed=True,
                citations=[],
                failures=[],
                hallucination_rejected=False,
            )

        active_redact = redact_text or self._redact_text or _DEFAULT_REDACTOR.text
        file_cache: dict[str, list[str]] = {}
        verified_list: list[EvidenceCitation] = []
        failures: list[str] = []
        hollow_redacted = False
        has_non_hollow_failure = False

        for idx, citation in enumerate(citations):
            try:
                norm_path = normalize_relative_posix(citation.file_path)
                if norm_path not in file_cache:
                    raw = safe_read_file_bytes(
                        root_dir,
                        norm_path,
                        allowed_files=allowed_files,
                        max_bytes=MAX_SINGLE_FILE_BYTES,
                        reject_binary=True,
                    )
                    file_cache[norm_path] = raw.decode("utf-8", errors="replace").splitlines()
            except SandboxAccessError as exc:
                failures.append(f"citation[{idx}]: {exc.status_code}: {active_redact(str(exc))}")
                verified_list.append(citation.model_copy(update={"verified": False}))
                has_non_hollow_failure = True
                continue

            lines = file_cache[norm_path]
            total_lines = len(lines)

            if citation.start_line > total_lines or citation.end_line > total_lines:
                safe_path = active_redact(citation.file_path)
                failures.append(
                    f"citation[{idx}]: line range {citation.start_line}-{citation.end_line} "
                    f"exceeds file '{safe_path}' length ({total_lines} lines)"
                )
                verified_list.append(citation.model_copy(update={"verified": False}))
                has_non_hollow_failure = True
                continue

            window_redact = (
                (lambda s, fp=norm_path: redact_file_text(s, fp))
                if redact_file_text is not None
                else active_redact
            )
            matched, is_hollow = self._check_window(
                lines,
                citation.start_line,
                citation.end_line,
                citation.symbol_or_quote,
                redact_text=window_redact,
                fallback_redact_text=active_redact if redact_file_text is not None else None,
            )
            if is_hollow:
                hollow_redacted = True
                safe_path = active_redact(citation.file_path)
                failures.append(
                    f"citation[{idx}]: hollow redacted evidence in "
                    f"{safe_path}:{citation.start_line}-{citation.end_line} "
                    f"(< {HOLLOW_REDACTED_MIN_CHARS} effective chars remaining after stripping "
                    f"{REDACTED_TOKEN})"
                )
                verified_list.append(citation.model_copy(update={"verified": False}))
                continue

            if not matched:
                safe_quote = active_redact(citation.symbol_or_quote)
                safe_path = active_redact(citation.file_path)
                failures.append(
                    f"citation[{idx}]: symbol/quote '{safe_quote}' not found "
                    f"within {safe_path}:{citation.start_line}-{citation.end_line} "
                    f"(±{self.line_tolerance} lines)"
                )
                verified_list.append(citation.model_copy(update={"verified": False}))
                has_non_hollow_failure = True
                continue

            verified_list.append(citation.model_copy(update={"verified": True}))

        passed = not failures
        return VerificationResult(
            passed=passed,
            citations=verified_list,
            failures=failures,
            hallucination_rejected=has_non_hollow_failure,
            hollow_redacted=hollow_redacted,
        )
