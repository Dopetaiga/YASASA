"""Deterministic priority-trimmed CaseboardDigest renderer (<= 2,500 chars)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import PurePosixPath

from .schemas import MAX_DIGEST_CHARS, CaseboardReport, HelperNote, HypothesisRecord
from .store import CaseboardStore

_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

DIGEST_OPEN_TAG = '<caseboard_digest untrusted="true">'
DIGEST_CLOSE_TAG = "</caseboard_digest>"

_CONCLUDED_STATUSES = frozenset(
    {
        "CONFIRMED",
        "NEEDS_REVIEW",
        "DISPROVED",
        "DROPPED_SINGLE_CAP",
        "DROPPED_GLOBAL_BUDGET",
        "DROPPED_DEDUP",
        "DROPPED_EARLY_STOP",
    }
)


def _neutralize_untrusted(text: str) -> str:
    """Strip ASCII control chars, flatten lines, and escape angle brackets."""
    cleaned = _CTRL_CHARS_RE.sub("", text)
    flattened = " ".join(cleaned.splitlines()).strip()
    return flattened.replace("<", "&lt;").replace(">", "&gt;")


def _parent_dir(path: str) -> str:
    parent = str(PurePosixPath(path).parent)
    return "" if parent == "." else parent


def _format_helper_line(note: HelperNote, redact: Callable[[str], str] | None) -> str:
    summary = redact(note.summary) if redact is not None else note.summary
    return (
        f"- [{note.verdict}] {_neutralize_untrusted(note.file_path)}:"
        f"{note.line_start}-{note.line_end} "
        f"{_neutralize_untrusted(note.symbol)} :: {_neutralize_untrusted(summary)}"
    )


def render_caseboard_digest(
    source: CaseboardStore | CaseboardReport,
    *,
    current_hypothesis: HypothesisRecord | None = None,
    max_chars: int = MAX_DIGEST_CHARS,
    redact_text: Callable[[str], str] | None = None,
) -> str:
    """Render a deterministic, bounded (<={max_chars} chars) untrusted digest block.

    Priority fill order (Change 10b design §3.1):
    1. repo_archetype & compact one-line trust_boundaries
    2. unsafe_bypassable helpers in same dir as (or named in) current_hypothesis.seed_files
    3. Remaining unsafe_bypassable, then safe_sanitizer helpers (last_referenced_seq desc)
    4. Concluded hypotheses one-line summaries (status | vuln_class | seed_file:line | title)
    """
    report = source.to_report() if isinstance(source, CaseboardStore) else source
    eff_max = min(
        MAX_DIGEST_CHARS, max(len(DIGEST_OPEN_TAG) + len(DIGEST_CLOSE_TAG) + 4, max_chars)
    )
    inner_budget = eff_max - len(DIGEST_OPEN_TAG) - len(DIGEST_CLOSE_TAG) - 2  # newlines

    def _clean(text: str) -> str:
        val = redact_text(text) if redact_text is not None else text
        return _neutralize_untrusted(val)

    seed_dirs: set[str] = set()
    seed_files: set[str] = set()
    if current_hypothesis is not None:
        for sf in current_hypothesis.seed_files:
            seed_files.add(sf)
            seed_dirs.add(_parent_dir(sf))

    lines: list[str] = []
    used = 0

    def _try_append(line: str) -> bool:
        nonlocal used
        cost = len(line) + (1 if lines else 0)
        if used + cost > inner_budget:
            return False
        lines.append(line)
        used += cost
        return True

    # 1. Archetype & trust boundaries
    _try_append(f"archetype: {report.repo_archetype}")
    for tb in sorted(report.trust_boundaries, key=lambda b: b.id):
        anchor_str = (
            f" @ {_clean(tb.evidence_anchor.file_path)}:{tb.evidence_anchor.line_start}"
            if tb.evidence_anchor is not None
            else ""
        )
        tb_line = (
            f"boundary: {_clean(tb.name)} | "
            f"{_clean(tb.untrusted_source)} -> {_clean(tb.privileged_sink)}{anchor_str}"
        )
        if not _try_append(tb_line):
            break

    # 2. Local unsafe_bypassable helpers (same dir or exact seed file)
    local_unsafe: list[HelperNote] = []
    other_unsafe: list[HelperNote] = []
    other_safe: list[HelperNote] = []
    for note in report.reviewed_helpers:
        is_local = bool(
            current_hypothesis is not None
            and (note.file_path in seed_files or _parent_dir(note.file_path) in seed_dirs)
        )
        if note.verdict == "unsafe_bypassable":
            (local_unsafe if is_local else other_unsafe).append(note)
        elif note.verdict == "safe_sanitizer":
            other_safe.append(note)

    sort_key = lambda n: (-n.last_referenced_seq, n.file_path, n.symbol)  # noqa: E731
    local_unsafe.sort(key=sort_key)
    other_unsafe.sort(key=sort_key)
    other_safe.sort(key=sort_key)

    if local_unsafe:
        _try_append("local_unsafe_helpers:")
        for note in local_unsafe:
            if not _try_append(_format_helper_line(note, redact_text)):
                break

    # 3. Remaining unsafe_bypassable then safe_sanitizer helpers
    remaining_helpers = [*other_unsafe, *other_safe]
    if remaining_helpers and used + 12 < inner_budget:
        _try_append("other_helpers:")
        for note in remaining_helpers:
            if not _try_append(_format_helper_line(note, redact_text)):
                break

    # 4. Concluded hypotheses one-line summaries
    concluded = [h for h in report.hypotheses if h.status in _CONCLUDED_STATUSES]
    concluded.sort(key=lambda h: (-h.priority, h.seed_files[0], h.seed_anchors[0].line_start, h.id))
    if concluded and used + 22 < inner_budget:
        _try_append("concluded_hypotheses:")
        for h in concluded:
            h_line = (
                f"- {h.status} | {_clean(h.vuln_class)} | "
                f"{_clean(h.seed_files[0])}:{h.seed_anchors[0].line_start} | {_clean(h.title)}"
            )
            if not _try_append(h_line):
                break

    body = "\n".join(lines)[:inner_budget]
    rendered = f"{DIGEST_OPEN_TAG}\n{body}\n{DIGEST_CLOSE_TAG}"
    if len(rendered) > eff_max:
        trim_len = max(0, inner_budget - (len(rendered) - eff_max))
        rendered = f"{DIGEST_OPEN_TAG}\n{body[:trim_len]}\n{DIGEST_CLOSE_TAG}"
    return rendered


def digest_sha256(digest_text: str) -> str:
    """Stable SHA-256 hex hash of a rendered CaseboardDigest for cache-key isolation."""
    return hashlib.sha256(digest_text.encode("utf-8")).hexdigest()
