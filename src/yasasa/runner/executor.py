"""Controlled YASA Python subprocess execution with isolated cwd and process-group cleanup."""

from __future__ import annotations

import ctypes
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..artifacts import ArtifactValidationError, RuleBundle, load_rule_bundle
from ..config import Settings
from ..languages import PYTHON_PROFILE, LanguageProfile
from ..models import NormalizedFinding, RuleManifest, ScanDiagnostics
from ..security import redact_log_text
from .normalizer import evaluate_scan_outputs
from .staging import StagingView, create_staging_view

_PR_SET_PDEATHSIG = 1
_LIBC: ctypes.CDLL | None = None
if sys.platform.startswith("linux"):
    try:
        _LIBC = ctypes.CDLL("libc.so.6")
        _LIBC.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _LIBC.prctl.restype = ctypes.c_int
    except OSError:
        _LIBC = None

_VERSION_PATTERN = re.compile(r"\b\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-]+)?\b")


def _bound_text(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    marker = b"\n...[truncated]...\n"
    budget = max(0, max_bytes - len(marker))
    head_len = budget // 2
    tail_len = budget - head_len
    bounded = encoded[:head_len] + marker + (encoded[-tail_len:] if tail_len > 0 else b"")
    return bounded.decode("utf-8", errors="replace")


@dataclass(frozen=True, slots=True)
class SubprocessOutcome:
    exit_code: int | None
    timed_out: bool
    stdout_text: str
    stderr_text: str
    cleanup_warnings: list[str]
    elapsed_ms: int


@dataclass(frozen=True, slots=True)
class RunResult:
    diagnostics: ScanDiagnostics
    findings: list[NormalizedFinding]
    rule_manifest: RuleManifest | None
    repo_fingerprint: str | None
    timed_out_shards: tuple[Any, ...] = ()


def _drain_stream(
    stream: object,
    chunks: list[bytes],
    max_capture_bytes: int,
) -> None:
    captured = 0
    truncated = False
    read = getattr(stream, "read", None)
    if read is None:
        return
    try:
        while True:
            data: bytes = read(8192)
            if not data:
                break
            if captured < max_capture_bytes:
                remaining = max_capture_bytes - captured
                chunks.append(data[:remaining])
                captured += min(len(data), remaining)
            elif not truncated:
                truncated = True
    finally:
        close = getattr(stream, "close", None)
        if close is not None:
            close()


def _make_isolated_preexec(parent_pid: int) -> Callable[[], None]:
    """Create a child preexec hook: new session + Linux PR_SET_PDEATHSIG(SIGKILL)."""

    def _preexec() -> None:
        os.setsid()
        if _LIBC is not None:
            _LIBC.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
            # Close the fork-to-prctl race window if parent already exited.
            if os.getppid() != parent_pid:
                os._exit(128 + int(signal.SIGKILL))

    return _preexec


def run_isolated_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
    term_grace_seconds: float = 2.0,
    max_capture_bytes: int = 262_144,
) -> SubprocessOutcome:
    """Run a command in its own process group with bounded stream draining and SIGTERM->SIGKILL."""
    started = time.monotonic()
    cleanup_warnings: list[str] = []

    popen_kwargs: dict[str, object] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if os.name == "posix":
        popen_kwargs["preexec_fn"] = _make_isolated_preexec(os.getpid())
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(list(cmd), **popen_kwargs)  # type: ignore[arg-type]

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    t_out = threading.Thread(
        target=_drain_stream,
        args=(proc.stdout, stdout_chunks, max_capture_bytes),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream,
        args=(proc.stderr, stderr_chunks, max_capture_bytes),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    timed_out = False
    exit_code: int | None = None

    try:
        exit_code = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError as exc:
            cleanup_warnings.append(f"SIGTERM process-group failed: {exc}")

        try:
            exit_code = proc.wait(timeout=term_grace_seconds)
        except subprocess.TimeoutExpired:
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as exc:
                cleanup_warnings.append(f"SIGKILL process-group failed: {exc}")
            try:
                exit_code = proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                cleanup_warnings.append("Direct child did not terminate after SIGKILL wait")
                exit_code = None
    finally:
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        if t_out.is_alive() or t_err.is_alive():
            cleanup_warnings.append(
                "Output reader thread did not finish cleanly after process exit"
            )

    elapsed_ms = int((time.monotonic() - started) * 1000)
    stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
    return SubprocessOutcome(
        exit_code=exit_code,
        timed_out=timed_out,
        stdout_text=stdout_text,
        stderr_text=stderr_text,
        cleanup_warnings=cleanup_warnings,
        elapsed_ms=elapsed_ms,
    )


CommandBuilder = Callable[[Path, Path, Path], list[str]]


_MINIMAL_SUBPROCESS_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TZ",
)


def build_minimal_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Construct a minimal env whitelist for YASA subprocesses, isolating host credentials."""
    env = {k: os.environ[k] for k in _MINIMAL_SUBPROCESS_ENV_KEYS if k in os.environ}
    if extra:
        env.update(extra)
    return env


class YasaPythonRunner:
    """Controlled runner for Ant Group's YASA-Engine Python static analyzer."""

    def __init__(
        self,
        settings: Settings,
        *,
        term_grace_seconds: float = 2.0,
        max_log_bytes: int = 16_384,
    ) -> None:
        self.settings = settings
        self.term_grace_seconds = term_grace_seconds
        self.max_log_bytes = max_log_bytes

    def check_binaries(self, *, profile: LanguageProfile = PYTHON_PROFILE) -> list[str]:
        errors: list[str] = []
        required: list[tuple[str, Path]] = [("yasa", self.settings.yasa_path)]
        if profile.requires_uast4py:
            required.append(("uast4py", self.settings.uast4py_path))
        for label, path in required:
            if not path.is_file():
                errors.append(
                    f"Missing {label} binary at {path}. "
                    f"Install Linux YASA tools or set YASASA_{label.upper()}_PATH."
                )
            elif not os.access(path, os.X_OK):
                errors.append(f"{label} binary at {path} is not executable. Run: chmod +x {path}")
        return errors

    def probe_version(
        self,
        *,
        profile: LanguageProfile = PYTHON_PROFILE,
        timeout_seconds: float = 15.0,
    ) -> tuple[str | None, list[str]]:
        """Safely probe YASA version in a dedicated writable temp cwd (never creates repo logs/)."""
        errors = self.check_binaries(profile=profile)
        if errors:
            return None, errors

        probe_cwd = Path(tempfile.mkdtemp(prefix="yasa_probe_"))
        try:
            env = build_minimal_subprocess_env()
            for flag in ("--version", "--help"):
                outcome = run_isolated_subprocess(
                    [str(self.settings.yasa_path), flag],
                    cwd=probe_cwd,
                    env=env,
                    timeout_seconds=timeout_seconds,
                    term_grace_seconds=self.term_grace_seconds,
                )
                combined = f"{outcome.stdout_text}\n{outcome.stderr_text}".strip()
                if outcome.timed_out:
                    return None, [f"yasa {flag} timed out after {timeout_seconds}s"]
                match = _VERSION_PATTERN.search(combined)
                if match:
                    return match.group(0), []
                if outcome.exit_code == 0 and combined:
                    first_line = combined.splitlines()[0].strip()
                    return first_line[:80], []
            return None, ["Unable to determine yasa version from --version or --help"]
        except OSError as exc:
            return None, [f"Failed to execute yasa binary: {exc}"]
        finally:
            shutil.rmtree(probe_cwd, ignore_errors=True)

    def _default_command(
        self,
        staging_dir: Path,
        merged_rule_path: Path,
        report_dir: Path,
        checker_ids: Sequence[str] | None = None,
        *,
        profile: LanguageProfile = PYTHON_PROFILE,
    ) -> list[str]:
        # Never pass --dumpEntrypoint during formal taint scans (design Section 2 / Context)
        eff_checkers = list(checker_ids) if checker_ids else [profile.default_checker_id]
        cmd = [
            str(self.settings.yasa_path),
            "--sourcePath",
            str(staging_dir),
            "--language",
            profile.yasa_language,
            "--checkerIds",
            ",".join(eff_checkers),
        ]
        if profile.requires_uast4py:
            cmd.extend(["--uastSDKPath", str(self.settings.uast4py_path)])
        cmd.extend(
            [
                "--ruleConfigFile",
                str(merged_rule_path),
                "--report",
                str(report_dir),
            ]
        )
        return cmd

    def _config_error_result(
        self,
        warnings: list[str],
        *,
        rule_manifest: RuleManifest | None = None,
        repo_fingerprint: str | None = None,
        excluded_dirs: list[str] | None = None,
        skipped_symlinks: dict[str, str] | None = None,
    ) -> RunResult:
        diagnostics = ScanDiagnostics(
            run_status="CONFIG_ERROR",
            yasa_exit_code=None,
            yasa_version=None,
            excluded_dirs=excluded_dirs or list(self.settings.excluded_dirs),
            skipped_symlinks=skipped_symlinks or {},
            parse_failures={},
            files_scanned=None,
            entrypoints_count=None,
            sources_count=None,
            sinks_count=None,
            mem_limit_env_mb=self.settings.yasa_mem_limit_delta_mb,
            timeout_seconds=self.settings.yasa_timeout_seconds,
            timed_out=False,
            log_excerpt="",
            warnings=warnings,
        )
        return RunResult(
            diagnostics=diagnostics,
            findings=[],
            rule_manifest=rule_manifest,
            repo_fingerprint=repo_fingerprint,
        )

    def run_scan(
        self,
        target_dir: Path,
        *,
        rule_paths: Sequence[str | Path],
        base_dir: Path | None = None,
        include_subdirs: Sequence[str] | None = None,
        output_dir: Path | None = None,
        cache_path: Path | None = None,
        staging: StagingView | None = None,
        command_builder: CommandBuilder | None = None,
        skip_binary_check: bool = False,
        yasa_version_override: str | None = None,
        profile: LanguageProfile = PYTHON_PROFILE,
        rule_bundle_override: RuleBundle | None = None,
    ) -> RunResult:
        """Run YASA against an isolated physical staging copy in a dedicated temp cwd."""
        # 1. Fail-fast binary & rule checks
        if not skip_binary_check:
            bin_errors = self.check_binaries(profile=profile)
            if bin_errors:
                return self._config_error_result(bin_errors)

        if rule_bundle_override is not None:
            rule_bundle = rule_bundle_override
        else:
            try:
                rule_bundle = load_rule_bundle(rule_paths, base_dir=base_dir)
            except ArtifactValidationError as exc:
                return self._config_error_result([str(exc)])

        # 2. Build or reuse isolated physical staging copy
        owns_staging = staging is None
        if staging is None:
            try:
                staging = create_staging_view(
                    target_dir,
                    excluded_dirs=self.settings.excluded_dirs,
                    include_subdirs=include_subdirs,
                    output_dir=output_dir,
                    cache_path=cache_path,
                    allowed_extensions=profile.source_extensions,
                )
            except ValueError as exc:
                return self._config_error_result([str(exc)], rule_manifest=rule_bundle.manifest)

        # 3. Create dedicated writable temp cwd + output dir completely outside target & staging
        work_dir = Path(tempfile.mkdtemp(prefix="yasa_work_"))
        report_dir = work_dir / "engine_report"
        report_dir.mkdir(parents=True, exist_ok=True)
        merged_rule_path = work_dir / "merged_rules.json"
        merged_rule_path.write_text(rule_bundle.to_json(), encoding="utf-8")

        try:
            yasa_version = yasa_version_override
            if yasa_version is None and not skip_binary_check:
                yasa_version, _ = self.probe_version(profile=profile)

            checker_ids = list(
                dict.fromkeys(
                    cid
                    for entry in rule_bundle.merged_rules
                    for cid in entry.get("checkerIds", [])
                    if isinstance(cid, str) and cid.strip()
                )
            ) or [profile.default_checker_id]

            if command_builder is not None:
                cmd = command_builder(staging.staging_dir, merged_rule_path, report_dir)
            else:
                cmd = self._default_command(
                    staging.staging_dir,
                    merged_rule_path,
                    report_dir,
                    checker_ids,
                    profile=profile,
                )
            if "--dumpEntrypoint" in cmd:
                return self._config_error_result(
                    ["--dumpEntrypoint must not be passed to formal taint scans"],
                    rule_manifest=rule_bundle.manifest,
                    repo_fingerprint=staging.repo_fingerprint,
                    excluded_dirs=staging.excluded_dirs,
                    skipped_symlinks=staging.skipped_symlinks,
                )

            env = build_minimal_subprocess_env(
                {"YASA_EP_MEM_LIMIT_DELTA_MB": str(self.settings.yasa_mem_limit_delta_mb)}
            )

            try:
                outcome = run_isolated_subprocess(
                    cmd,
                    cwd=work_dir,
                    env=env,
                    timeout_seconds=float(self.settings.yasa_timeout_seconds),
                    term_grace_seconds=self.term_grace_seconds,
                )
            except OSError as exc:
                diagnostics = ScanDiagnostics(
                    run_status="ENGINE_ERROR",
                    yasa_exit_code=None,
                    yasa_version=yasa_version,
                    excluded_dirs=staging.excluded_dirs,
                    skipped_symlinks=staging.skipped_symlinks,
                    parse_failures={},
                    files_scanned=None,
                    entrypoints_count=None,
                    sources_count=None,
                    sinks_count=None,
                    mem_limit_env_mb=self.settings.yasa_mem_limit_delta_mb,
                    timeout_seconds=self.settings.yasa_timeout_seconds,
                    timed_out=False,
                    log_excerpt="",
                    warnings=[f"Failed to launch YASA subprocess: {exc}"],
                )
                return RunResult(
                    diagnostics=diagnostics,
                    findings=[],
                    rule_manifest=rule_bundle.manifest,
                    repo_fingerprint=staging.repo_fingerprint,
                )

            combined_logs = "\n".join(
                part for part in (outcome.stdout_text, outcome.stderr_text) if part
            )
            redacted_logs = redact_log_text(combined_logs)
            bounded_excerpt = _bound_text(redacted_logs, self.max_log_bytes)

            sarif_path = report_dir / "report.sarif"
            summary_path = report_dir / "scan_summary.json"
            run_status, findings, summary_counts, parse_failures, eval_warnings = (
                evaluate_scan_outputs(
                    exit_code=outcome.exit_code if outcome.exit_code is not None else -1,
                    timed_out=outcome.timed_out,
                    sarif_path=sarif_path,
                    summary_path=summary_path,
                    log_text=redacted_logs,
                    staging=staging,
                    default_checker_id=profile.default_checker_id,
                )
            )

            all_warnings = [*outcome.cleanup_warnings, *eval_warnings]
            diagnostics = ScanDiagnostics(
                run_status=run_status,
                yasa_exit_code=outcome.exit_code,
                yasa_version=yasa_version,
                excluded_dirs=staging.excluded_dirs,
                skipped_symlinks=staging.skipped_symlinks,
                parse_failures=parse_failures,
                files_scanned=summary_counts.files_scanned,
                entrypoints_count=summary_counts.entrypoints_count,
                sources_count=summary_counts.sources_count,
                sinks_count=summary_counts.sinks_count,
                mem_limit_env_mb=self.settings.yasa_mem_limit_delta_mb,
                timeout_seconds=self.settings.yasa_timeout_seconds,
                timed_out=outcome.timed_out,
                log_excerpt=bounded_excerpt,
                warnings=all_warnings,
            )
            return RunResult(
                diagnostics=diagnostics,
                findings=findings,
                rule_manifest=rule_bundle.manifest,
                repo_fingerprint=staging.repo_fingerprint,
            )
        finally:
            if owns_staging:
                staging.cleanup()
            shutil.rmtree(work_dir, ignore_errors=True)
