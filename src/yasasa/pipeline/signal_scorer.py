"""Stage 3 0-Token Signal Scorer with archetype weighting and per-directory throttling."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..caseboard.schemas import Archetype
from ..tools.sandbox import MAX_SINGLE_FILE_BYTES, SandboxAccessError, StagingFileSandbox

MAX_SIGNALS_PER_DIR = 2
MAX_TOTAL_SIGNALS = 30
MAX_SIGNAL_SCORE = 15

_COMMON_DANGER_PATTERNS: tuple[tuple[re.Pattern[str], str, int], ...] = (
    (
        re.compile(r"\b(os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output))\b"),
        "CWE-78:CommandInjection",
        6,
    ),
    (re.compile(r"\b(eval|exec|pickle\.loads?|yaml\.load\s*\()"), "CWE-94:CodeInjection", 6),
    (
        re.compile(
            r"\b(httpx\.|requests\.(?:get|post|put|delete|request)|urllib\.request|fetch\s*\()"
        ),
        "CWE-918:SSRF",
        5,
    ),
    (
        re.compile(r"\b(open\s*\(|pathlib\.Path|shutil\.(?:copy|move|rmtree)|fs\.(?:read|write))"),
        "CWE-22:PathTraversal",
        3,
    ),
    (
        re.compile(r"\b(execute\s*\(.*%|\.format\(|f[\"']SELECT\s)"),
        "CWE-89:SQLInjection",
        5,
    ),
    (
        re.compile(r"\b(child_process|execSync|spawnSync|spawn\s*\()"),
        "CWE-78:CommandInjection",
        6,
    ),
)

_ARCHETYPE_ENTRY_PATTERNS: dict[Archetype, tuple[re.Pattern[str], ...]] = {
    "web_api": (
        re.compile(r"@(?:app|router|bp|api)\.(?:get|post|put|delete|patch|route)\b"),
        re.compile(r"\b(?:FastAPI|Flask|APIRouter|express\(|app\.use\()\b"),
    ),
    "cli_local": (
        re.compile(r"\b(?:argparse|typer|click|commander|yargs)\b"),
        re.compile(r"@(?:app|cli)\.command\b"),
    ),
    "library_protocol": (
        re.compile(r"\b(?:parse|decode|deserialize|unpack|loads)\s*\("),
        re.compile(r"\b(?:xml|tarfile|zipfile|jwt|oauth|saml)\b", re.IGNORECASE),
    ),
    "agent_mcp": (
        re.compile(r"@(?:mcp|server|agent)\.tool\b"),
        re.compile(r"\b(?:FastMCP|ToolCall|call_tool|handle_tool|mcp_server)\b"),
    ),
    "mixed": (
        re.compile(r"@(?:app|router|mcp|cli)\.(?:get|post|route|tool|command)\b"),
        re.compile(r"\b(?:FastAPI|Flask|FastMCP|argparse|express\()\b"),
    ),
}


@dataclass(frozen=True, slots=True)
class SignalCandidate:
    """One 0-Token scored signal candidate with normalized 0..15 score."""

    file_path: str
    line_start: int
    line_end: int
    vuln_class: str
    score: int
    reason: str
    symbol: str | None = None


def _parent_dir(rel_path: str) -> str:
    parent = str(PurePosixPath(rel_path).parent)
    return "" if parent == "." else parent


def score_repository_signals(
    sandbox: StagingFileSandbox,
    *,
    archetype: Archetype = "mixed",
    max_per_dir: int = MAX_SIGNALS_PER_DIR,
    max_total: int = MAX_TOTAL_SIGNALS,
    candidate_files: Sequence[str] | None = None,
) -> list[SignalCandidate]:
    """Deterministically score files in sandbox (0 Token) with max_per_dir cap."""
    if max_per_dir < 1:
        raise ValueError("max_per_dir must be >= 1")
    if max_total < 0:
        raise ValueError("max_total must be >= 0")

    files = sorted(candidate_files) if candidate_files is not None else sorted(sandbox.sorted_files)
    entry_patterns = _ARCHETYPE_ENTRY_PATTERNS.get(archetype, _ARCHETYPE_ENTRY_PATTERNS["mixed"])

    scored: list[SignalCandidate] = []
    for rel_path in files:
        if rel_path not in sandbox.accessible_files:
            continue
        try:
            raw = sandbox.read_bytes_raw(rel_path, max_bytes=MAX_SINGLE_FILE_BYTES)
        except (SandboxAccessError, AttributeError):
            try:
                from ..tools.sandbox import safe_read_file_bytes

                raw = safe_read_file_bytes(
                    sandbox.staging_dir,
                    rel_path,
                    allowed_files=sandbox.accessible_files,
                    max_bytes=MAX_SINGLE_FILE_BYTES,
                    reject_binary=True,
                )
            except SandboxAccessError:
                continue

        text = raw.decode("utf-8", errors="replace")
        if not text.strip():
            continue
        lines = text.splitlines()

        entry_hits = sum(1 for pat in entry_patterns if pat.search(text))
        best_line = 0
        best_vuln = "CWE-20:InputValidation"
        best_weight = 0
        total_danger = 0
        hit_reasons: list[str] = []

        for line_no, line in enumerate(lines, start=1):
            for pat, vuln_class, weight in _COMMON_DANGER_PATTERNS:
                if pat.search(line):
                    total_danger += weight
                    if weight > best_weight:
                        best_weight = weight
                        best_line = line_no
                        best_vuln = vuln_class
                    if vuln_class not in hit_reasons:
                        hit_reasons.append(vuln_class)

        if best_line == 0:
            if entry_hits == 0:
                continue
            for line_no, line in enumerate(lines, start=1):
                if any(pat.search(line) for pat in entry_patterns):
                    best_line = line_no
                    break
            best_vuln = "CWE-284:AccessControl"
            hit_reasons.append(f"{archetype}_entrypoint")

        raw_score = min(MAX_SIGNAL_SCORE, min(10, total_danger) + min(5, entry_hits * 3))
        if raw_score <= 0:
            continue
        scored.append(
            SignalCandidate(
                file_path=rel_path,
                line_start=best_line,
                line_end=min(len(lines), best_line + 2),
                vuln_class=best_vuln,
                score=raw_score,
                reason=f"archetype={archetype}; hits={','.join(hit_reasons[:3])}",
            )
        )

    # Sort descending by score; tie-break by (file_path, line_start, vuln_class)
    scored.sort(key=lambda s: (-s.score, s.file_path, s.line_start, s.vuln_class))

    # Enforce per-directory cap (max 2 signals per parent directory by default)
    dir_counts: dict[str, int] = {}
    selected: list[SignalCandidate] = []
    for cand in scored:
        parent = _parent_dir(cand.file_path)
        count = dir_counts.get(parent, 0)
        if count >= max_per_dir:
            continue
        dir_counts[parent] = count + 1
        selected.append(cand)
        if len(selected) >= max_total:
            break

    return selected
