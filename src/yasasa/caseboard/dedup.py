"""Three-field hypothesis deduplication helpers (pure leaf module)."""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass

from .schemas import AnchorRef, HypothesisRecord

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def validate_accessible_repo_path(
    raw_path: object,
    accessible_files: Collection[str] | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Validate a RAW repo-relative POSIX path BEFORE any leading-slash normalization.

    Returns (normalized_path, error_status_code, error_message).
    """
    if not isinstance(raw_path, str):
        return None, "INVALID_PATH", "path must be a string"
    stripped = raw_path.strip()
    if not stripped:
        return None, "INVALID_PATH", "path must not be empty"
    if "\x00" in stripped:
        return None, "INVALID_PATH", "path must not contain NUL bytes"
    if "\\" in stripped:
        return None, "INVALID_PATH", "path must use POSIX separators only"
    if stripped.startswith("/"):
        return None, "INVALID_PATH", f"Absolute path rejected: {stripped}"
    if _WIN_DRIVE_RE.match(stripped):
        return None, "INVALID_PATH", f"Drive-prefixed path rejected: {stripped}"
    raw_segments = stripped.split("/")
    if ".." in raw_segments:
        return None, "INVALID_PATH", f"Traversal segment rejected: {stripped}"
    while stripped.startswith("./"):
        stripped = stripped[2:]
    norm_segments = stripped.split("/")
    if any(seg in {"", ".", ".."} for seg in norm_segments):
        return None, "INVALID_PATH", f"Invalid path segment in: {stripped}"
    if accessible_files is not None and stripped not in accessible_files:
        return (
            None,
            "DENIED_POLICY",
            f"File '{stripped}' is not in model_accessible_files",
        )
    return stripped, None, None


def normalize_dedup_file(file_path: str) -> str:
    """Normalize a repository-relative POSIX path for deduplication keys."""
    cleaned = file_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def normalize_dedup_symbol(symbol: str | None) -> str | None:
    """Normalize optional symbol names, mapping blank values to None."""
    if symbol is None:
        return None
    cleaned = symbol.strip()
    return cleaned or None


def normalize_vuln_class(vuln_class: str) -> str:
    """Normalize vulnerability class identifiers (e.g., CWE-918:SSRF -> cwe-918)."""
    cleaned = vuln_class.strip().lower()
    if ":" in cleaned:
        prefix = cleaned.split(":", 1)[0].strip()
        if prefix.startswith("cwe-"):
            return prefix
    return cleaned


def compute_line_bucket(line_start: int) -> int:
    """Return non-negative 10-line bucket index for a 1-based line number."""
    if line_start < 1:
        raise ValueError("line_start must be >= 1")
    return line_start // 10


@dataclass(frozen=True, slots=True)
class DedupKey:
    """Split three-field deduplication identity plus anchor span for overlap checks."""

    dedup_file: str
    dedup_symbol: str | None
    dedup_line_bucket: int
    vuln_class: str
    line_start: int
    line_end: int

    @classmethod
    def from_fields(
        cls,
        *,
        file_path: str,
        symbol: str | None,
        line_start: int,
        line_end: int,
        vuln_class: str,
    ) -> DedupKey:
        return cls(
            dedup_file=normalize_dedup_file(file_path),
            dedup_symbol=normalize_dedup_symbol(symbol),
            dedup_line_bucket=compute_line_bucket(line_start),
            vuln_class=normalize_vuln_class(vuln_class),
            line_start=line_start,
            line_end=max(line_start, line_end),
        )

    @classmethod
    def from_record(cls, record: HypothesisRecord) -> DedupKey:
        anchor: AnchorRef = record.seed_anchors[0]
        return cls(
            dedup_file=normalize_dedup_file(record.dedup_file),
            dedup_symbol=normalize_dedup_symbol(record.dedup_symbol),
            dedup_line_bucket=record.dedup_line_bucket,
            vuln_class=normalize_vuln_class(record.vuln_class),
            line_start=anchor.line_start,
            line_end=anchor.line_end,
        )


def _ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def is_duplicate_key(existing: DedupKey, candidate: DedupKey) -> bool:
    """Check whether two hypotheses represent the same underlying security claim.

    Rules (from Change 10b design §3.2):
    - Must match normalized dedup_file and normalized vuln_class.
    - Both symbols non-None and equal -> duplicate.
    - Either symbol None and dedup_line_bucket equal -> duplicate.
    - Both symbols non-None and distinct -> duplicate only if same bucket AND overlapping lines.
    """
    if existing.dedup_file != candidate.dedup_file:
        return False
    if existing.vuln_class != candidate.vuln_class:
        return False
    if existing.dedup_symbol is not None and candidate.dedup_symbol is not None:
        if existing.dedup_symbol == candidate.dedup_symbol:
            return True
        return existing.dedup_line_bucket == candidate.dedup_line_bucket and _ranges_overlap(
            existing.line_start, existing.line_end, candidate.line_start, candidate.line_end
        )
    return existing.dedup_line_bucket == candidate.dedup_line_bucket


def is_duplicate_hypothesis(existing: HypothesisRecord, candidate: HypothesisRecord) -> bool:
    return is_duplicate_key(DedupKey.from_record(existing), DedupKey.from_record(candidate))
