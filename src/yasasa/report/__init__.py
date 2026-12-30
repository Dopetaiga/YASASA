"""Offline export of an existing audit report and optional defensive advisory drafts."""

from __future__ import annotations

import errno
import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING, Any

import jinja2

from ..caseboard.schemas import CASEBOARD_FILENAME, CaseboardReport
from ..models import AnyAuditReport, AuditReportV13
from ..recon.schemas import RULE_OVERLAY_FILENAME, RuleOverlay, serialize_rule_overlay
from ..runtime_diagnostics import FILENAME, RuntimeDiagnostics, serialize_diagnostics
from ._advisory import eligible_advisory_items, render_advisory_markdown, write_advisory_drafts
from ._caseboard import render_review_queue_markdown, write_caseboard_sidecars
from ._markdown import markdown
from ._sanitize import sanitize_report
from ._view import HIGH, REVIEW, REVIEW_NOTE, SECONDARY, WARNING_NOTE, ReportView, display

if TYPE_CHECKING:
    from ._disclosure import (
        DisclosureConfigError,
        DisclosurePackageResult,
        package_disclosure_bundle,
    )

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
    "render_review_queue_markdown",
    "sanitize_report",
    "write_caseboard_sidecars",
    "write_reports",
]

_DISCLOSURE_EXPORTS = frozenset(
    {"DisclosureConfigError", "DisclosurePackageResult", "package_disclosure_bundle"}
)


def __getattr__(name: str) -> Any:
    if name in _DISCLOSURE_EXPORTS:
        from . import _disclosure

        return getattr(_disclosure, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
    overlay_path: Path | None = None
    caseboard_path: Path | None = None
    review_queue_path: Path | None = None

    @property
    def run_dir(self) -> Path:
        return self.json_path.parent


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


def _run_directory(root: Path, run_id: str) -> Path:
    if (
        not run_id.strip()
        or run_id in {".", ".."}
        or "/" in run_id
        or "\\" in run_id
        or "\x00" in run_id
        or PureWindowsPath(run_id).drive
    ):
        raise ValueError("Invalid audit run ID")
    return root / run_id


def _check_no_symlinks(path: Path) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.absolute().parents):
        raise OSError(errno.ELOOP, "Symbolic link in report path")


def _stage_and_replace(path: Path, content: str) -> None:
    _check_no_symlinks(path)
    if path.exists() and not path.is_file():
        raise OSError(errno.EISDIR if path.is_dir() else errno.EINVAL, "Invalid report target")
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent, delete_on_close=False
    ) as staged:
        staged.write(content)
        staged.close()
        _check_no_symlinks(path)
        os.replace(staged.name, path)


def write_reports(
    report: AnyAuditReport,
    output_dir: Path,
    *,
    target_dir: Path | None = None,
    extra_secrets: Sequence[str] = (),
    emit_advisories: bool = False,
    elapsed_ms_fn: Callable[[], int] | None = None,
    diagnostics_builder: Callable[[], RuntimeDiagnostics] | None = None,
    overlay_builder: Callable[[], str] | None = None,
    caseboard_builder: Callable[[], CaseboardReport] | None = None,
) -> RenderedReportPaths:
    """Publish redacted display files first, then atomically publish audit_report.json last."""
    from ..runner.staging import validate_output_dir

    try:
        validate_output_dir(output_dir, target_dir)
    except ValueError as exc:
        raise ReportWriteError(f"非法输出目录（{report.run_status}）：{exc}") from None

    cleaned = sanitize_report(report, extra_secrets=extra_secrets)
    target = "报告目录"
    advisory_paths: dict[str, Path] = {}
    try:
        run_dir = _run_directory(output_dir, cleaned.run_id)
        _check_no_symlinks(output_dir)
        _check_no_symlinks(run_dir)
        if output_dir.exists() and not output_dir.is_dir():
            raise OSError(errno.ENOTDIR, "Output root is not a directory")
        output_dir.mkdir(parents=True, exist_ok=True)
        run_dir.mkdir(exist_ok=False)

        if emit_advisories:
            target = "advisories"
            advisory_paths = write_advisory_drafts(cleaned, run_dir)

        advisory_links = {fid: f"advisories/{fid}.md" for fid in advisory_paths}
        # Timed exports sample elapsed_ms only after both views have been published.
        view = ReportView(
            cleaned, advisory_links=advisory_links, show_elapsed=elapsed_ms_fn is None
        )
        paths = RenderedReportPaths(
            run_dir / "audit_report.json",
            run_dir / "audit_report.md",
            run_dir / "audit_report.html",
            advisory_paths=advisory_paths,
        )

        for path, content in (
            (paths.markdown_path, markdown(view)),
            (paths.html_path, _html(view)),
        ):
            target = path.name
            _stage_and_replace(path, content)

        if diagnostics_builder is not None:
            target = FILENAME
            attachment = serialize_diagnostics(
                diagnostics_builder(), cleaned.run_id, "audit", extra_secrets
            )
            _stage_and_replace(run_dir / FILENAME, attachment)

        overlay_path: Path | None = None
        if overlay_builder is not None:
            target = RULE_OVERLAY_FILENAME
            raw_overlay = overlay_builder()
            validated_overlay = RuleOverlay.model_validate_json(raw_overlay, strict=True)
            safe_overlay = serialize_rule_overlay(validated_overlay, extra_secrets=extra_secrets)
            overlay_path = run_dir / RULE_OVERLAY_FILENAME
            _stage_and_replace(overlay_path, safe_overlay)

        caseboard_path: Path | None = None
        review_queue_path: Path | None = None
        if caseboard_builder is not None:
            target = CASEBOARD_FILENAME
            caseboard_path, review_queue_path = write_caseboard_sidecars(
                caseboard_builder(), run_dir, extra_secrets=extra_secrets
            )

        if elapsed_ms_fn is not None and isinstance(cleaned, AuditReportV13):
            cleaned = cleaned.model_copy(update={"elapsed_ms": elapsed_ms_fn()})

        target = paths.json_path.name
        json_text = json.dumps(cleaned.model_dump(mode="json"), ensure_ascii=False, indent=2)
        _stage_and_replace(paths.json_path, json_text)
        if overlay_path is not None or caseboard_path is not None:
            paths = RenderedReportPaths(
                paths.json_path,
                paths.markdown_path,
                paths.html_path,
                advisory_paths=paths.advisory_paths,
                overlay_path=overlay_path,
                caseboard_path=caseboard_path,
                review_queue_path=review_queue_path,
            )
    except (OSError, ValueError) as exc:
        # Do not include arbitrary paths or OS-supplied input in terminal diagnostics.
        if isinstance(exc, OSError) and exc.errno:
            reason = os.strerror(exc.errno)
        else:
            reason = type(exc).__name__
        raise ReportWriteError(f"无法写入{target}（{report.run_status}）：{reason}") from None
    return paths
