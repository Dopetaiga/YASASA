"""Atomic, Fail-Closed publisher for caseboard.json and review_queue.md sidecars."""

from __future__ import annotations

import errno
import os
from collections.abc import Sequence
from pathlib import Path
from tempfile import NamedTemporaryFile

from ..caseboard.schemas import (
    CASEBOARD_FILENAME,
    REVIEW_QUEUE_FILENAME,
    CaseboardReport,
    sanitize_caseboard_report,
    serialize_caseboard,
)
from ..security import RedactionError, contains_unredacted_credential
from ._markdown import _inline

_REVIEW_QUEUE_STATUSES = frozenset({"CONFIRMED", "NEEDS_REVIEW"})


def render_review_queue_markdown(
    report: CaseboardReport,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Render defensive review_queue.md containing ONLY active CONFIRMED / NEEDS_REVIEW items."""
    cleaned = sanitize_caseboard_report(report, extra_secrets=extra_secrets)
    items = [h for h in cleaned.hypotheses if h.status in _REVIEW_QUEUE_STATUSES]
    items.sort(
        key=lambda h: (
            0 if h.status == "CONFIRMED" else 1,
            -h.priority,
            h.seed_files[0],
            h.seed_anchors[0].line_start,
            h.id,
        )
    )

    dropped_early_stop = sum(1 for h in cleaned.hypotheses if h.status == "DROPPED_EARLY_STOP")

    lines: list[str] = [
        "# Human Review Queue (`--audit-profile agent`)",
        "",
        f"> **Run ID**: `{_inline(cleaned.run_id)}` | "
        f"**Archetype**: `{cleaned.repo_archetype}` | "
        f"**Budget Profile**: `{cleaned.budget_profile}` | "
        f"**Early Stopped**: `{cleaned.early_stopped}` | "
        f"Dropped (Early Stop): {dropped_early_stop}",
        ">",
        "> Defensive static-analysis queue only (contains **no exploit payloads**). "
        "Items dropped by dedup, early stop, or budget caps are recorded in `caseboard.json` only.",
        "",
    ]

    if not items:
        lines.append("No active `CONFIRMED` or `NEEDS_REVIEW` hypotheses require manual review.")
        lines.append("")
    else:
        for idx, h in enumerate(items, start=1):
            anchor = h.seed_anchors[0]
            lines.extend(
                [
                    f"## {idx}. [{h.status}] {_inline(h.title)}",
                    "",
                    f"- **Hypothesis ID**: `{h.id}` (depth=`{h.depth}`, origin=`{h.origin}`, "
                    f"tier=`{h.planner_tier}`, priority=`{h.priority}`)",
                    f"- **Class**: `{_inline(h.vuln_class)}`",
                    f"- **Primary Anchor**: "
                    f"`{_inline(anchor.file_path)}:{anchor.line_start}-{anchor.line_end}`",
                    f"- **Attacker Premise**: {_inline(h.attacker_premise)}",
                    f"- **Expected Failure**: {_inline(h.expected_failure)}",
                ]
            )
            if h.verdict_summary:
                lines.append(f"- **Summary**: {_inline(h.verdict_summary)}")
            if h.verified_citations:
                lines.append("- **Verified Citations**:")
                for cit in h.verified_citations:
                    lines.append(f"  - `{_inline(cit.file_path)}:{cit.line_start}-{cit.line_end}`")
            lines.extend(
                [
                    "- **2-Minute Verification Checklist**:",
                    f"  - [ ] Confirm untrusted callers can reach "
                    f"`{_inline(anchor.file_path)}:{anchor.line_start}`.",
                    "  - [ ] Confirm no upstream middleware, allowlist, or sanitizer "
                    "blocks the premise.",
                    "",
                ]
            )

    rendered = "\n".join(lines).rstrip() + "\n"
    if contains_unredacted_credential(rendered, extra_secrets):
        raise RedactionError("Unredacted credential detected in review_queue.md")
    return rendered


def _check_no_symlinks(path: Path) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.absolute().parents):
        raise OSError(errno.ELOOP, "Symbolic link in caseboard sidecar path")


def _atomic_write_text(path: Path, content: str) -> None:
    _check_no_symlinks(path)
    if path.exists() and not path.is_file():
        raise OSError(errno.EISDIR if path.is_dir() else errno.EINVAL, "Invalid sidecar target")
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent, delete_on_close=False
    ) as staged:
        staged.write(content)
        staged.close()
        _check_no_symlinks(path)
        os.replace(staged.name, path)


def write_caseboard_sidecars(
    report: CaseboardReport,
    run_dir: Path,
    *,
    extra_secrets: Sequence[str] = (),
) -> tuple[Path, Path]:
    """Atomically write redacted caseboard.json and review_queue.md into run_dir.

    RedactionError ALWAYS propagates Fail-Closed without writing partial files.
    """
    caseboard_json = serialize_caseboard(report, extra_secrets=extra_secrets)
    review_queue_md = render_review_queue_markdown(report, extra_secrets=extra_secrets)

    run_dir.mkdir(parents=True, exist_ok=True)
    caseboard_path = run_dir / CASEBOARD_FILENAME
    review_queue_path = run_dir / REVIEW_QUEUE_FILENAME
    _atomic_write_text(caseboard_path, caseboard_json)
    _atomic_write_text(review_queue_path, review_queue_md)
    return caseboard_path, review_queue_path
