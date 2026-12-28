"""Offline export of an existing audit report and optional defensive advisory drafts."""

import errno
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory

import jinja2

from ..models import AnyAuditReport
from ..runner.staging import validate_output_dir
from ._advisory import eligible_advisory_items, render_advisory_markdown, write_advisory_drafts
from ._disclosure import DisclosureConfigError, DisclosurePackageResult, package_disclosure_bundle
from ._markdown import markdown
from ._sanitize import sanitize_report
from ._view import HIGH, REVIEW, REVIEW_NOTE, SECONDARY, WARNING_NOTE, ReportView, display

__all__ = [
    "DisclosureConfigError",
    "DisclosurePackageResult",
    "RenderedReportPaths",
    "ReportWriteError",
    "eligible_advisory_items",
    "package_disclosure_bundle",
    "render_advisory_markdown",
    "render_html",
    "render_markdown",
    "sanitize_report",
    "write_reports",
]

_ENV = jinja2.Environment(
    loader=jinja2.PackageLoader(__name__, "."),
    autoescape=jinja2.select_autoescape(["html", "xml"], default=True),
    undefined=jinja2.StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


class ReportWriteError(OSError):
    """An output directory or report file could not be written."""


@dataclass(frozen=True)
class RenderedReportPaths:
    json_path: Path
    markdown_path: Path
    html_path: Path
    advisory_paths: dict[str, Path] = field(default_factory=dict)


def _html(view: ReportView) -> str:
    return _ENV.get_template("report.html").render(
        view=view,
        display=display,
        high=HIGH,
        review=REVIEW,
        secondary=SECONDARY,
        review_note=REVIEW_NOTE,
        warning_note=WARNING_NOTE,
    )


def render_markdown(report: AnyAuditReport, *, extra_secrets: Sequence[str] = ()) -> str:
    return markdown(ReportView(sanitize_report(report, extra_secrets=extra_secrets)))


def render_html(report: AnyAuditReport, *, extra_secrets: Sequence[str] = ()) -> str:
    return _html(ReportView(sanitize_report(report, extra_secrets=extra_secrets)))


def write_reports(
    report: AnyAuditReport,
    output_dir: Path,
    *,
    target_dir: Path | None = None,
    extra_secrets: Sequence[str] = (),
    emit_advisories: bool = False,
) -> RenderedReportPaths:
    """Stage only redacted text and replace each destination without following file links."""
    try:
        validate_output_dir(output_dir, target_dir)
    except ValueError as exc:
        raise ReportWriteError(f"非法输出目录（{report.run_status}）：{exc}") from None

    cleaned = sanitize_report(report, extra_secrets=extra_secrets)
    target = "报告目录"
    advisory_paths: dict[str, Path] = {}
    try:
        if emit_advisories:
            target = "advisories"
            advisory_paths = write_advisory_drafts(cleaned, output_dir)

        advisory_links = {fid: f"advisories/{fid}.md" for fid in advisory_paths}
        view = ReportView(cleaned, advisory_links=advisory_links)
        paths = RenderedReportPaths(
            output_dir / "audit_report.json",
            output_dir / "audit_report.md",
            output_dir / "audit_report.html",
            advisory_paths=advisory_paths,
        )

        documents = {
            paths.json_path: json.dumps(
                cleaned.model_dump(mode="json"), ensure_ascii=False, indent=2
            ),
            paths.markdown_path: markdown(view),
            paths.html_path: _html(view),
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=output_dir) as staging:
            for path, content in documents.items():
                target = path.name
                if path.is_dir():
                    raise IsADirectoryError(errno.EISDIR, "目标为目录")
                (Path(staging) / target).write_text(content, encoding="utf-8")
            for path in documents:
                target = path.name
                (Path(staging) / target).replace(path)
    except (OSError, ValueError) as exc:
        # Do not include arbitrary paths or OS-supplied input in terminal diagnostics.
        if isinstance(exc, OSError) and exc.errno:
            reason = os.strerror(exc.errno)
        else:
            reason = type(exc).__name__
        raise ReportWriteError(f"无法写入{target}（{report.run_status}）：{reason}") from None
    return paths
