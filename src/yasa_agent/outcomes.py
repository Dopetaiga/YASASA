"""Local report outcome feedback contract, atomic persistence, and read-only aggregation."""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import statistics
from collections import Counter
from collections.abc import Iterator, Mapping
from collections.abc import Set as AbstractSet
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import Field, StrictBool, ValidationError, model_validator

from .eval.models import (
    UsageStatus,
    parse_eval_report_json,
    parse_evolution_report_json,
)
from .models.contracts import _Record, parse_audit_report_json
from .report import ReportWriteError

RUN_ID_PATTERN = re.compile(r"^[0-9a-f]{16}$")
FEEDBACK_SCHEMA_VERSION = "1.0"
FEEDBACK_FILENAME = "feedback.json"
REPORT_MAX_BYTES = 16 * 1024 * 1024
FEEDBACK_MAX_BYTES = 16 * 1024
MAX_CANDIDATE_DIRS = 10_000

ReportKind = Literal["audit", "eval", "evolve"]
HelpfulDecision = Literal["pending", "acted", "no_action"]
NoActionReason = Literal["duplicate", "not_applicable", "unclear", "other"]

REPORT_FILENAMES: tuple[tuple[ReportKind, str], ...] = (
    ("audit", "audit_report.json"),
    ("eval", "eval_report.json"),
    ("evolve", "evolution_report.json"),
)

DEFAULT_ENABLED_REPORT_VERSIONS: dict[ReportKind, frozenset[str]] = {
    "audit": frozenset({"1.2"}),
    "eval": frozenset({"1.1"}),
    "evolve": frozenset({"1.0"}),
}

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class OutcomeValidationError(ValueError):
    """Target run, report, or feedback failed strict contract or boundary validation."""


class OutcomePathError(OutcomeValidationError):
    """Root or candidate path is missing, non-directory, or traverses a symlink."""


class OutcomeSpecialFileError(OutcomeValidationError):
    """A candidate or file is a symlink or special non-regular file."""


class OutcomeSizeLimitError(OutcomeValidationError):
    """A report or feedback file exceeds the strict byte limit."""


class OutcomeConflictError(OutcomeValidationError):
    """Multiple top-level reports exist in the same run directory."""


class OutcomeInvalidReportError(OutcomeValidationError):
    """Top-level report failed schema, version, encoding, or run_id validation."""


class OutcomeInvalidFeedbackError(OutcomeValidationError):
    """feedback.json failed schema, encoding, or run_id validation."""


class OutcomeReadError(OutcomeValidationError):
    """Filesystem read or permission failure prevented inspection."""


class FeedbackAlreadyExistsError(OutcomeValidationError):
    """Atomic first-time creation collided with an existing feedback.json."""


class OutcomeStatsIncompleteError(OutcomeValidationError):
    """Root traversal failed or candidate count exceeded the traversal limit."""


class FeedbackRecord(_Record):
    """Strict local user feedback attached to a single run_id."""

    schema_version: Literal["1.0"]
    run_id: Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{16}$")]
    helpful: StrictBool | None
    decision: HelpfulDecision
    review_seconds: Annotated[int, Field(strict=True, ge=0)] | None
    external_feedback: StrictBool | None
    reason: NoActionReason | None

    @model_validator(mode="after")
    def validate_decision_reason(self) -> Self:
        if self.decision == "no_action":
            if self.reason is None:
                raise ValueError("reason is required when decision is no_action")
        elif self.reason is not None:
            raise ValueError("reason must be null unless decision is no_action")
        return self


@dataclass(frozen=True, slots=True)
class ParsedRunReport:
    kind: ReportKind
    run_id: str
    schema_version: str
    usage_status: UsageStatus
    llm_calls: int
    tokens: int


@dataclass(frozen=True, slots=True)
class FeedbackTarget:
    run_id: str
    report: ParsedRunReport
    existing_feedback: FeedbackRecord | None


@dataclass(frozen=True, slots=True)
class UsageAggregate:
    runs: int = 0
    llm_calls: int = 0
    tokens: int = 0


@dataclass(frozen=True, slots=True)
class OutcomeStats:
    valid_runs: int = 0
    runs_by_kind: dict[ReportKind, int] = field(default_factory=dict)
    unreviewed_runs: int = 0
    valid_feedback_runs: int = 0
    invalid_feedback_runs: int = 0
    helpful_yes: int = 0
    helpful_no: int = 0
    helpful_unknown: int = 0
    decision_pending: int = 0
    decision_acted: int = 0
    decision_no_action: int = 0
    no_action_reasons: dict[NoActionReason, int] = field(default_factory=dict)
    review_seconds_samples: tuple[int, ...] = ()
    median_review_seconds: float | None = None
    external_yes: int = 0
    external_no: int = 0
    external_unknown: int = 0
    usage_by_status: dict[UsageStatus, UsageAggregate] = field(default_factory=dict)
    anomalies: dict[str, int] = field(default_factory=dict)

    @property
    def total_anomalies(self) -> int:
        return sum(self.anomalies.values())


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not RUN_ID_PATTERN.fullmatch(run_id):
        raise OutcomeValidationError("Invalid run_id format; expected 16 lowercase hex chars")
    return run_id


def parse_feedback_json(
    raw: str | bytes | Mapping[str, Any], *, expected_run_id: str | None = None
) -> FeedbackRecord:
    """Strictly parse feedback.json without exposing raw input on failure."""
    if isinstance(raw, (str, bytes)):
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError, UnicodeDecodeError):
            raise OutcomeInvalidFeedbackError("Invalid feedback JSON") from None
    elif isinstance(raw, Mapping):
        data = dict(raw)
    else:
        raise OutcomeInvalidFeedbackError("Unsupported feedback payload type")
    if not isinstance(data, dict):
        raise OutcomeInvalidFeedbackError("Feedback JSON must be an object")
    try:
        record = FeedbackRecord.model_validate(data)
    except ValidationError:
        raise OutcomeInvalidFeedbackError("Invalid feedback schema or field value") from None
    if expected_run_id is not None and record.run_id != expected_run_id:
        raise OutcomeInvalidFeedbackError("Feedback run_id mismatch")
    return record


def serialize_feedback_json(record: FeedbackRecord) -> str:
    validated = FeedbackRecord.model_validate(record.model_dump())
    text = validated.model_dump_json(indent=2) + "\n"
    if len(text.encode("utf-8")) > FEEDBACK_MAX_BYTES:
        raise OutcomeSizeLimitError("Feedback payload exceeds 16 KiB limit")
    return text


def _effective_versions(
    enabled_versions: Mapping[ReportKind, AbstractSet[str]] | None,
) -> dict[ReportKind, AbstractSet[str]]:
    base: dict[ReportKind, AbstractSet[str]] = {
        kind: frozenset(versions) for kind, versions in DEFAULT_ENABLED_REPORT_VERSIONS.items()
    }
    if enabled_versions is not None:
        for kind, versions in enabled_versions.items():
            base[kind] = frozenset(versions)
    return base


@contextmanager
def _open_dir_nofollow(path: Path) -> Iterator[int]:
    try:
        expanded = path.expanduser().absolute()
        fd = os.open("/", _DIR_FLAGS)
    except (OSError, RuntimeError):
        raise OutcomePathError("Cannot open root directory") from None
    try:
        for name in expanded.parts[1:]:
            if name == ".":
                continue
            try:
                st = os.lstat(name, dir_fd=fd)
            except FileNotFoundError:
                raise OutcomePathError("Directory does not exist") from None
            except OSError:
                raise OutcomeReadError("Cannot inspect directory") from None
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise OutcomePathError("Path component must be a non-symlink directory")
            try:
                child = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except OSError:
                raise OutcomeReadError("Cannot open directory") from None
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_child_dir_nofollow(parent_fd: int, name: str) -> Iterator[int]:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        raise OutcomePathError("Run directory does not exist") from None
    except OSError:
        raise OutcomeReadError("Cannot inspect run directory") from None
    if stat.S_ISLNK(st.st_mode):
        raise OutcomeSpecialFileError("Run directory must not be a symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise OutcomeSpecialFileError("Run entry must be a directory")
    try:
        child_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError:
        raise OutcomeReadError("Cannot open run directory") from None
    try:
        yield child_fd
    finally:
        os.close(child_fd)


def _read_bounded_file(dir_fd: int, filename: str, max_bytes: int) -> bytes:
    st = os.lstat(filename, dir_fd=dir_fd)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OutcomeSpecialFileError("File must be a non-symlink regular file")
    fd = os.open(filename, _READ_FLAGS, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OutcomeSpecialFileError("File must be a regular file")
        if info.st_size > max_bytes:
            raise OutcomeSizeLimitError("File exceeds size limit")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise OutcomeSizeLimitError("File exceeds size limit")
    return data


def _load_top_level_report(
    cand_fd: int,
    expected_run_id: str,
    versions: Mapping[ReportKind, AbstractSet[str]],
) -> ParsedRunReport | None:
    present: list[tuple[ReportKind, str]] = []
    for kind, filename in REPORT_FILENAMES:
        try:
            os.lstat(filename, dir_fd=cand_fd)
        except FileNotFoundError:
            continue
        except OSError:
            raise OutcomeReadError("Cannot inspect report file") from None
        present.append((kind, filename))

    if not present:
        return None
    if len(present) > 1:
        raise OutcomeConflictError("Multiple top-level reports in run directory")

    kind, filename = present[0]
    try:
        raw_bytes = _read_bounded_file(cand_fd, filename, REPORT_MAX_BYTES)
    except (OutcomeSpecialFileError, OutcomeSizeLimitError):
        raise
    except OSError:
        raise OutcomeReadError("Cannot read top-level report") from None

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, RecursionError):
        raise OutcomeInvalidReportError("Invalid top-level report JSON") from None
    if not isinstance(payload, dict):
        raise OutcomeInvalidReportError("Top-level report must be a JSON object")

    version = payload.get("schema_version")
    if not isinstance(version, str) or version not in versions[kind]:
        raise OutcomeInvalidReportError("Unsupported or disabled report schema_version")

    try:
        if kind == "audit":
            audit_rep = parse_audit_report_json(payload)
            if audit_rep.run_id != expected_run_id:
                raise OutcomeInvalidReportError("Report run_id mismatch")
            return ParsedRunReport(
                kind="audit",
                run_id=audit_rep.run_id,
                schema_version=audit_rep.schema_version,
                usage_status=audit_rep.telemetry.usage_status,
                llm_calls=audit_rep.telemetry.llm_calls_used,
                tokens=sum(audit_rep.telemetry.tokens_by_tier.values()),
            )
        if kind == "eval":
            eval_rep = parse_eval_report_json(payload)
            if eval_rep.run_id != expected_run_id:
                raise OutcomeInvalidReportError("Report run_id mismatch")
            return ParsedRunReport(
                kind="eval",
                run_id=eval_rep.run_id,
                schema_version=eval_rep.schema_version,
                usage_status=eval_rep.usage_status,
                llm_calls=eval_rep.total_llm_calls,
                tokens=eval_rep.total_tokens,
            )
        evo_rep = parse_evolution_report_json(payload)
        if evo_rep.run_id != expected_run_id:
            raise OutcomeInvalidReportError("Report run_id mismatch")
        return ParsedRunReport(
            kind="evolve",
            run_id=evo_rep.run_id,
            schema_version=evo_rep.schema_version,
            usage_status=evo_rep.usage_status,
            llm_calls=evo_rep.total_llm_calls,
            tokens=evo_rep.total_tokens,
        )
    except OutcomeInvalidReportError:
        raise
    except (ValidationError, ValueError, TypeError):
        raise OutcomeInvalidReportError("Invalid top-level report contract") from None


def _load_feedback(cand_fd: int, expected_run_id: str) -> FeedbackRecord | None:
    try:
        os.lstat(FEEDBACK_FILENAME, dir_fd=cand_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise OutcomeReadError("Cannot inspect feedback file") from None

    try:
        raw_bytes = _read_bounded_file(cand_fd, FEEDBACK_FILENAME, FEEDBACK_MAX_BYTES)
    except (OutcomeSpecialFileError, OutcomeSizeLimitError):
        raise
    except OSError:
        raise OutcomeReadError("Cannot read feedback file") from None

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise OutcomeInvalidFeedbackError("Invalid feedback UTF-8 encoding") from None
    return parse_feedback_json(text, expected_run_id=expected_run_id)


def load_feedback_target(
    root: Path,
    run_id: str,
    *,
    enabled_versions: Mapping[ReportKind, AbstractSet[str]] | None = None,
) -> FeedbackTarget:
    """Validate root/<run_id>/, unique supported report, and optional existing feedback."""
    validate_run_id(run_id)
    versions = _effective_versions(enabled_versions)
    with _open_dir_nofollow(root) as root_fd, _open_child_dir_nofollow(root_fd, run_id) as cand_fd:
        parsed_report = _load_top_level_report(cand_fd, run_id, versions)
        if parsed_report is None:
            raise OutcomeInvalidReportError("No top-level report found in run directory")
        existing = _load_feedback(cand_fd, run_id)
        return FeedbackTarget(run_id=run_id, report=parsed_report, existing_feedback=existing)


def save_feedback(
    root: Path,
    run_id: str,
    record: FeedbackRecord,
    *,
    update: bool = False,
    enabled_versions: Mapping[ReportKind, AbstractSet[str]] | None = None,
) -> FeedbackRecord:
    """Atomically create (never overwrite) or explicitly replace feedback.json."""
    validate_run_id(run_id)
    if record.run_id != run_id:
        raise OutcomeValidationError("Feedback run_id must match target run_id")
    payload_bytes = serialize_feedback_json(record).encode("utf-8")
    versions = _effective_versions(enabled_versions)

    with _open_dir_nofollow(root) as root_fd, _open_child_dir_nofollow(root_fd, run_id) as cand_fd:
        parsed_report = _load_top_level_report(cand_fd, run_id, versions)
        if parsed_report is None:
            raise OutcomeInvalidReportError("No top-level report found in run directory")
        existing = _load_feedback(cand_fd, run_id)
        if not update and existing is not None:
            raise FeedbackAlreadyExistsError("Feedback already exists")
        if update and existing is None:
            raise OutcomeValidationError("No existing feedback to update")

        tmp_name = f".feedback.tmp.{secrets.token_hex(8)}"
        tmp_created = False
        try:
            try:
                fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=cand_fd,
                )
                tmp_created = True
                with os.fdopen(fd, "wb") as stream:
                    stream.write(payload_bytes)
                    stream.flush()
            except OSError as exc:
                reason = os.strerror(exc.errno) if exc.errno else type(exc).__name__
                raise ReportWriteError(f"无法写入反馈文件：{reason}") from None

            if not update:
                try:
                    os.link(tmp_name, FEEDBACK_FILENAME, src_dir_fd=cand_fd, dst_dir_fd=cand_fd)
                except FileExistsError:
                    raise FeedbackAlreadyExistsError("Feedback already exists") from None
                except OSError as exc:
                    reason = os.strerror(exc.errno) if exc.errno else type(exc).__name__
                    raise ReportWriteError(f"无法创建反馈文件：{reason}") from None
            else:
                try:
                    st = os.lstat(FEEDBACK_FILENAME, dir_fd=cand_fd)
                except FileNotFoundError:
                    raise OutcomeValidationError(
                        "Existing feedback disappeared before update"
                    ) from None
                except OSError as exc:
                    reason = os.strerror(exc.errno) if exc.errno else type(exc).__name__
                    raise ReportWriteError(f"无法检查既有反馈：{reason}") from None
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise OutcomeSpecialFileError(
                        "Existing feedback must be a regular non-symlink file"
                    )
                try:
                    os.replace(tmp_name, FEEDBACK_FILENAME, src_dir_fd=cand_fd, dst_dir_fd=cand_fd)
                    tmp_created = False
                except OSError as exc:
                    reason = os.strerror(exc.errno) if exc.errno else type(exc).__name__
                    raise ReportWriteError(f"无法更新反馈文件：{reason}") from None
        finally:
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=cand_fd)
                except OSError:
                    pass

    return record


def summarize_outcomes(
    root: Path,
    *,
    enabled_versions: Mapping[ReportKind, AbstractSet[str]] | None = None,
) -> OutcomeStats:
    """Read-only offline aggregation across direct <run_id>/ subdirectories of root."""
    versions = _effective_versions(enabled_versions)
    try:
        ctx = _open_dir_nofollow(root)
        root_fd = ctx.__enter__()
    except OutcomeValidationError as exc:
        raise OutcomeStatsIncompleteError(str(exc)) from None

    try:
        try:
            with os.scandir(root_fd) as it:
                candidates = (entry.name for entry in it if RUN_ID_PATTERN.fullmatch(entry.name))
                candidate_names = sorted(islice(candidates, MAX_CANDIDATE_DIRS + 1))
        except OSError:
            raise OutcomeStatsIncompleteError("Cannot list root directory") from None

        if len(candidate_names) > MAX_CANDIDATE_DIRS:
            raise OutcomeStatsIncompleteError("Candidate directory limit exceeded")

        valid_runs = 0
        runs_by_kind: Counter[ReportKind] = Counter()
        unreviewed_runs = 0
        valid_feedback_runs = 0
        invalid_feedback_runs = 0
        helpful_yes = 0
        helpful_no = 0
        helpful_unknown = 0
        decision_pending = 0
        decision_acted = 0
        decision_no_action = 0
        no_action_reasons: Counter[NoActionReason] = Counter()
        review_seconds_samples: list[int] = []
        external_yes = 0
        external_no = 0
        external_unknown = 0
        usage_by_status: dict[UsageStatus, UsageAggregate] = {}
        anomalies: Counter[str] = Counter()

        for name in candidate_names:
            try:
                st = os.lstat(name, dir_fd=root_fd)
            except FileNotFoundError:
                continue
            except OSError:
                anomalies["read_errors"] += 1
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                anomalies["link_or_special_files"] += 1
                continue

            try:
                cand_fd = os.open(name, _DIR_FLAGS, dir_fd=root_fd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    anomalies["link_or_special_files"] += 1
                else:
                    anomalies["read_errors"] += 1
                continue

            try:
                try:
                    parsed_report = _load_top_level_report(cand_fd, name, versions)
                except OutcomeConflictError:
                    anomalies["conflicting_reports"] += 1
                    continue
                except OutcomeSizeLimitError:
                    anomalies["oversized_reports"] += 1
                    continue
                except OutcomeSpecialFileError:
                    anomalies["link_or_special_files"] += 1
                    continue
                except OutcomeReadError:
                    anomalies["read_errors"] += 1
                    continue
                except OutcomeInvalidReportError:
                    anomalies["invalid_reports"] += 1
                    continue

                if parsed_report is None:
                    try:
                        os.lstat(FEEDBACK_FILENAME, dir_fd=cand_fd)
                    except FileNotFoundError:
                        continue
                    except OSError:
                        anomalies["orphan_feedback"] += 1
                        continue
                    anomalies["orphan_feedback"] += 1
                    continue

                valid_runs += 1
                runs_by_kind[parsed_report.kind] += 1
                prev = usage_by_status.get(parsed_report.usage_status, UsageAggregate())
                usage_by_status[parsed_report.usage_status] = UsageAggregate(
                    runs=prev.runs + 1,
                    llm_calls=prev.llm_calls + parsed_report.llm_calls,
                    tokens=prev.tokens + parsed_report.tokens,
                )

                try:
                    fb = _load_feedback(cand_fd, name)
                except (
                    OutcomeInvalidFeedbackError,
                    OutcomeSizeLimitError,
                    OutcomeSpecialFileError,
                    OutcomeReadError,
                ):
                    invalid_feedback_runs += 1
                    anomalies["invalid_feedback"] += 1
                    continue

                if fb is None:
                    unreviewed_runs += 1
                    external_unknown += 1
                    continue

                valid_feedback_runs += 1
                if fb.helpful is True:
                    helpful_yes += 1
                elif fb.helpful is False:
                    helpful_no += 1
                else:
                    helpful_unknown += 1

                if fb.decision == "pending":
                    decision_pending += 1
                elif fb.decision == "acted":
                    decision_acted += 1
                else:
                    decision_no_action += 1
                    if fb.reason is not None:
                        no_action_reasons[fb.reason] += 1

                if fb.review_seconds is not None:
                    review_seconds_samples.append(fb.review_seconds)

                if fb.external_feedback is True:
                    external_yes += 1
                elif fb.external_feedback is False:
                    external_no += 1
                else:
                    external_unknown += 1
            finally:
                os.close(cand_fd)
    finally:
        ctx.__exit__(None, None, None)

    median_val: float | None = (
        float(statistics.median(review_seconds_samples)) if review_seconds_samples else None
    )
    ordered_usage = {
        status: usage_by_status[status]
        for status in ("actual", "mixed", "estimated", "none")
        if status in usage_by_status
    }
    return OutcomeStats(
        valid_runs=valid_runs,
        runs_by_kind={k: runs_by_kind[k] for k in ("audit", "eval", "evolve") if runs_by_kind[k]},
        unreviewed_runs=unreviewed_runs,
        valid_feedback_runs=valid_feedback_runs,
        invalid_feedback_runs=invalid_feedback_runs,
        helpful_yes=helpful_yes,
        helpful_no=helpful_no,
        helpful_unknown=helpful_unknown,
        decision_pending=decision_pending,
        decision_acted=decision_acted,
        decision_no_action=decision_no_action,
        no_action_reasons={
            r: no_action_reasons[r]
            for r in ("duplicate", "not_applicable", "unclear", "other")
            if no_action_reasons[r]
        },
        review_seconds_samples=tuple(review_seconds_samples),
        median_review_seconds=median_val,
        external_yes=external_yes,
        external_no=external_no,
        external_unknown=external_unknown,
        usage_by_status=ordered_usage,
        anomalies=dict(sorted(anomalies.items())),
    )


def _format_rate(numerator: int, denominator: int) -> str:
    return f"{numerator}/{denominator}" if denominator > 0 else "N/A"


def _format_median(value: float | None) -> str:
    if value is None:
        return "N/A"
    if value.is_integer():
        return f"{int(value)}s"
    return f"{value:.1f}s"


def format_outcome_stats(stats: OutcomeStats) -> str:
    """Format read-only outcome summary text for stdout (never prints paths or content)."""
    helpful_den = stats.helpful_yes + stats.helpful_no
    action_den = stats.decision_acted + stats.decision_no_action
    kinds_str = ", ".join(f"{k}={v}" for k, v in stats.runs_by_kind.items()) or "none"
    reasons_str = ", ".join(f"{k}={v}" for k, v in stats.no_action_reasons.items()) or "none"

    lines = [
        "YASA-Agent Local Report Outcomes Summary",
        f"Valid runs: {stats.valid_runs} ({kinds_str})",
        f"Feedback coverage: {_format_rate(stats.valid_feedback_runs, stats.valid_runs)} | "
        f"missing_feedback={stats.unreviewed_runs} | "
        f"invalid_feedback={stats.invalid_feedback_runs}",
        f"Helpfulness rate: {_format_rate(stats.helpful_yes, helpful_den)} | "
        f"helpful={stats.helpful_yes}, not_helpful={stats.helpful_no}, "
        f"uncertain={stats.helpful_unknown}",
        f"Action rate: {_format_rate(stats.decision_acted, action_den)} | "
        f"acted={stats.decision_acted}, no_action={stats.decision_no_action}, "
        f"pending={stats.decision_pending}",
        f"No-action reasons: {reasons_str}",
        f"Review seconds: samples={len(stats.review_seconds_samples)} | "
        f"median={_format_median(stats.median_review_seconds)}",
        f"External feedback: yes={stats.external_yes}, no={stats.external_no}, "
        f"unknown={stats.external_unknown}",
        "Usage by status (top-level only, not converted to cost):",
    ]
    if stats.usage_by_status:
        for status, agg in stats.usage_by_status.items():
            lines.append(
                f"  - {status}: runs={agg.runs}, calls={agg.llm_calls}, tokens={agg.tokens}"
            )
    else:
        lines.append("  - none")
    if stats.anomalies:
        anom_str = ", ".join(f"{k}={v}" for k, v in stats.anomalies.items())
        lines.append(f"Anomalies ({stats.total_anomalies}): {anom_str}")
    else:
        lines.append("Anomalies: 0")
    return "\n".join(lines)
