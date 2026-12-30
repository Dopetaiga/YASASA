"""Defensive community Security Advisory / Issue Markdown draft exporter."""

from __future__ import annotations

import errno
import os
import re
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile

from ..models import AnyAuditReport, AuditVerdictV1, NormalizedFindingV1
from ._markdown import _block, _inline

_SAFE_HEX_ID_RE = re.compile(r"^[a-f0-9]{16}$")


def validate_advisory_finding_id(finding_id: str) -> str:
    """Enforce strict 16-char lowercase hex filename to prevent traversal or collision."""
    if not isinstance(finding_id, str) or not _SAFE_HEX_ID_RE.fullmatch(finding_id):
        raise ValueError(
            "Unsafe finding_id rejected for advisory filename (expected 16 lowercase hex chars)"
        )
    return finding_id


def eligible_advisory_items(
    report: AnyAuditReport,
) -> list[tuple[NormalizedFindingV1, AuditVerdictV1]]:
    """Select ONLY verified, hallucination-free HIGH_CONFIDENCE non-single_pass_llm findings."""
    findings_by_id = {f.finding_id: f for f in report.findings}
    eligible: list[tuple[NormalizedFindingV1, AuditVerdictV1]] = []
    seen_ids: set[str] = set()

    for verdict in report.verdicts:
        if verdict.status != "HIGH_CONFIDENCE":
            continue
        if verdict.verification_status != "PASSED":
            continue
        if verdict.hallucination_rejected:
            continue
        if not any(ev.verified for ev in verdict.evidence):
            continue
        finding = findings_by_id.get(verdict.finding_id)
        if finding is None:
            continue
        if finding.checker_id == "single_pass_llm" or finding.entrypoint_attr == "single_pass_llm":
            continue
        if verdict.finding_id in seen_ids:
            raise ValueError(
                f"Duplicate finding_id rejected for advisory export: {verdict.finding_id}"
            )
        seen_ids.add(verdict.finding_id)
        eligible.append((finding, verdict))

    eligible.sort(key=lambda pair: (-(pair[1].confidence or 0.0), pair[0].finding_id))
    return eligible


def render_advisory_markdown(
    finding: NormalizedFindingV1,
    verdict: AuditVerdictV1,
    report: AnyAuditReport,
) -> str:
    """Render a strictly defensive, sanitized upstream community disclosure draft."""
    if finding.checker_id == "agent_pivot":
        channel_desc = (
            "autonomous pivot hypothesis-driven investigation (derived from a prior "
            "agent hypothesis) and deterministic source-line verification"
        )
    elif finding.checker_id == "agent_hypothesis":
        channel_desc = (
            "autonomous hypothesis-driven investigation and deterministic source-line verification"
        )
    elif finding.checker_id == "deterministic_sink_fallback":
        channel_desc = "deterministic sink localization + bounded reverse-trace verification"
    else:
        channel_desc = "static taint analysis and deterministic source-line verification"
    lines: list[str] = [
        f"# Security Advisory Draft: {_inline(finding.cwe_tag)} in `{_inline(finding.sink_file)}`",
        "",
        f"> **Disclosure & Transparency Note**: This draft was produced by {channel_desc} "
        "(`yasasa`). It contains **no exploit "
        "payloads or attack scripts**. Please confirm every item in the 2-minute maintainer "
        "checklist manually before submitting to upstream maintainers.",
        "",
        "## Summary",
        "",
        f"- **Repository**: `{_inline(report.target_repo_name)}`",
        f"- **Finding ID**: `{_inline(finding.finding_id)}`",
        f"- **Classification**: `{_inline(finding.cwe_tag)}` (`{_inline(finding.rule_name)}`)",
        f"- **Confidence**: `{verdict.confidence}` (Source Citation Verification: `PASSED`)",
        f"- **Entrypoint**: `{_inline(finding.entrypoint_file)}` :: "
        f"`{_inline(finding.entrypoint_func)}` ({_inline(finding.entrypoint_attr)})",
        f"- **Sink Location**: `{_inline(finding.sink_file)}:{finding.sink_line}`",
        "",
    ]
    if verdict.falsification_summary:
        lines.extend(
            [
                "## Static Analysis Rationale",
                "",
                _inline(verdict.falsification_summary),
                "",
            ]
        )

    lines.extend(["## Verified Source Evidence Chain", ""])
    verified_citations = [ev for ev in verdict.evidence if ev.verified]
    for idx, ev in enumerate(verified_citations, start=1):
        lines.extend(
            [
                f"### Evidence {idx}: `{_inline(ev.file_path)}:{ev.start_line}-{ev.end_line}`",
                "",
                f"- **Reason**: {_inline(ev.reason)}",
                "",
                _block(ev.symbol_or_quote),
                "",
            ]
        )

    lines.extend(["## 2-Minute Maintainer Precondition Checklist", ""])
    if verdict.checklist:
        for item in verdict.checklist:
            lines.append(
                f"- [ ] {_inline(item.question)} "
                f"(`{_inline(item.file_path)}:{item.line}`, "
                f"expected if affected: `{item.expected_if_vulnerable}`)"
            )
    else:
        lines.append(
            "- [ ] Confirm whether the entrypoint is reachable by untrusted callers "
            "without upstream authentication or allowlist validation."
        )
    lines.append("")

    if verdict.remediation_suggestion:
        lines.extend(
            [
                "## Recommended Defensive Remediation",
                "",
                _inline(verdict.remediation_suggestion),
                "",
            ]
        )

    return "\n".join(lines).rstrip() + "\n"


def write_advisory_drafts(
    cleaned_report: AnyAuditReport,
    output_dir: Path,
) -> dict[str, Path]:
    """Atomically write eligible advisory drafts inside output_dir/advisories/ via pinned dir_fd."""
    items = eligible_advisory_items(cleaned_report)
    if not items:
        return {}

    # Validate all filenames BEFORE touching the filesystem
    validated: list[tuple[str, NormalizedFindingV1, AuditVerdictV1]] = [
        (validate_advisory_finding_id(finding.finding_id), finding, verdict)
        for finding, verdict in items
    ]

    output_dir.mkdir(parents=True, exist_ok=True)
    advisories_dir = output_dir / "advisories"
    try:
        st_adv = os.lstat(advisories_dir)
    except FileNotFoundError:
        advisories_dir.mkdir(exist_ok=False)
    else:
        if stat.S_ISLNK(st_adv.st_mode) or not stat.S_ISDIR(st_adv.st_mode):
            raise OSError(errno.ELOOP, "advisories path must be a real directory, not a symlink")

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    dir_fd = os.open(advisories_dir, dir_flags)
    written: dict[str, Path] = {}
    try:
        for fid, finding, verdict in validated:
            filename = f"{fid}.md"
            dest = advisories_dir / filename
            try:
                st_dest = os.lstat(filename, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISLNK(st_dest.st_mode) or not stat.S_ISREG(st_dest.st_mode):
                    raise OSError(
                        errno.ELOOP, f"Refusing to overwrite non-regular file: {filename}"
                    )

            content = render_advisory_markdown(finding, verdict, cleaned_report)
            tmp_name: str | None = None
            try:
                with NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=advisories_dir,
                    prefix=f".tmp_{fid}_",
                    suffix=".md",
                    delete=False,
                ) as tmp_fh:
                    tmp_fh.write(content)
                    tmp_fh.flush()
                    tmp_name = Path(tmp_fh.name).name
                os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                tmp_name = None
            finally:
                if tmp_name is not None:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
            written[fid] = dest
    finally:
        os.close(dir_fd)
    return written
