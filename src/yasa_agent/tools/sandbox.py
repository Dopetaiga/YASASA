"""TOCTOU-resistant read-only file sandbox over staging model_accessible_files."""

from __future__ import annotations

import fnmatch
import os
import stat
import time
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ..runner.staging import MODEL_ACCESS_MAX_BYTES

TOOL_IMPL_VERSION = "tools_v3"
MAX_SINGLE_FILE_BYTES = MODEL_ACCESS_MAX_BYTES  # 262_144 (256 KiB)
MAX_SCAN_BYTES = 2 * 1024 * 1024  # 2 MiB cumulative scan cap
MAX_SCAN_FILES = 500
MAX_TOOL_OUTPUT_CHARS = 4_000
DEFAULT_TOOL_TIMEOUT_SECONDS = 2.0


class SandboxAccessError(ValueError):
    """Structured denial from StagingFileSandbox (never leaks raw host paths)."""

    def __init__(self, status_code: str, message: str) -> None:
        self.status_code = status_code
        super().__init__(message)


def normalize_relative_posix(raw_path: str) -> str:
    """Validate and normalize a relative POSIX path without traversal or NUL bytes."""
    if not isinstance(raw_path, str):
        raise SandboxAccessError("INVALID_PATH", "Path must be a string")
    cleaned = raw_path.strip()
    if not cleaned or "\x00" in cleaned or "\\" in cleaned or cleaned.startswith("/"):
        raise SandboxAccessError("DENIED_POLICY", "Invalid or absolute path rejected")
    parts = [p for p in PurePosixPath(cleaned).parts if p not in {"", "."}]
    if not parts or any(p == ".." for p in parts):
        raise SandboxAccessError("DENIED_POLICY", "Path traversal rejected")
    return "/".join(parts)


def safe_read_file_bytes(
    root_dir: Path,
    rel_path: str,
    *,
    allowed_files: Collection[str] | None = None,
    max_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_remaining_scan_bytes: int | None = None,
    reject_binary: bool = True,
) -> bytes:
    """Read a regular file under root_dir using pinned dir_fd + per-component O_NOFOLLOW + fstat."""
    normalized = normalize_relative_posix(rel_path)
    if allowed_files is not None and normalized not in allowed_files:
        raise SandboxAccessError("DENIED_POLICY", "File is outside the model-accessible whitelist")

    resolved_root = root_dir.resolve()
    parts = normalized.split("/")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    open_fds: list[int] = []
    try:
        cur_fd = os.open(resolved_root, dir_flags)
        open_fds.append(cur_fd)

        for comp in parts[:-1]:
            try:
                next_fd = os.open(comp, dir_flags | nofollow, dir_fd=cur_fd)
            except FileNotFoundError:
                raise SandboxAccessError("NOT_FOUND", "Directory component not found") from None
            except OSError:
                raise SandboxAccessError(
                    "DENIED_POLICY", "Symlink or non-directory component rejected"
                ) from None
            open_fds.append(next_fd)
            cur_fd = next_fd

        try:
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow, dir_fd=cur_fd)
        except FileNotFoundError:
            raise SandboxAccessError("NOT_FOUND", "Target file not found") from None
        except OSError:
            raise SandboxAccessError(
                "DENIED_POLICY", "Symlink or unreadable file rejected"
            ) from None
        open_fds.append(file_fd)

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise SandboxAccessError("DENIED_POLICY", "Non-regular file rejected")
        if st.st_size > max_bytes:
            raise SandboxAccessError(
                "EXCEEDS_SIZE_LIMIT", f"File exceeds single-file limit ({max_bytes} bytes)"
            )
        if max_remaining_scan_bytes is not None and st.st_size > max_remaining_scan_bytes:
            raise SandboxAccessError(
                "SCAN_BUDGET_EXCEEDED",
                "Cumulative read scan byte budget exceeded before reading file",
            )

        effective_limit = (
            min(max_bytes, max_remaining_scan_bytes)
            if max_remaining_scan_bytes is not None
            else max_bytes
        )
        chunks: list[bytes] = []
        remaining = effective_limit + 1
        while remaining > 0:
            chunk = os.read(file_fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > effective_limit:
            if max_remaining_scan_bytes is not None and len(data) <= max_bytes:
                raise SandboxAccessError(
                    "SCAN_BUDGET_EXCEEDED",
                    "Cumulative read scan byte budget exceeded while reading file",
                )
            raise SandboxAccessError(
                "EXCEEDS_SIZE_LIMIT", f"File grew past single-file limit ({max_bytes} bytes)"
            )
        if reject_binary and b"\x00" in data:
            raise SandboxAccessError("BINARY_FILE_REJECTED", "Binary file rejected")
        return data
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


@dataclass(frozen=True, slots=True)
class BoundedTextResult:
    text: str
    truncated: bool


class StagingFileSandbox:
    """Read-only file sandbox strictly confined to model_accessible_files inside staging_dir."""

    def __init__(
        self,
        staging_dir: Path,
        model_accessible_files: Collection[str],
        *,
        max_file_bytes: int = MAX_SINGLE_FILE_BYTES,
        max_scan_bytes: int = MAX_SCAN_BYTES,
        max_scan_files: int = MAX_SCAN_FILES,
        max_output_chars: int = MAX_TOOL_OUTPUT_CHARS,
        timeout_seconds: float = DEFAULT_TOOL_TIMEOUT_SECONDS,
    ) -> None:
        self.staging_dir = staging_dir.resolve()
        self.accessible_files: frozenset[str] = frozenset(model_accessible_files)
        self.sorted_files: tuple[str, ...] = tuple(sorted(self.accessible_files))
        self.max_file_bytes = max_file_bytes
        self.max_scan_bytes = max_scan_bytes
        self.max_scan_files = max_scan_files
        self.max_output_chars = max_output_chars
        self.timeout_seconds = timeout_seconds

    def new_deadline(self) -> float:
        return time.monotonic() + self.timeout_seconds

    @staticmethod
    def check_deadline(deadline: float) -> None:
        if time.monotonic() > deadline:
            raise SandboxAccessError("TIMEOUT", "Read-only tool exceeded wall-clock timeout")

    def normalize_allowed_path(self, raw_path: str) -> str:
        normalized = normalize_relative_posix(raw_path)
        if normalized not in self.accessible_files:
            raise SandboxAccessError(
                "DENIED_POLICY", "Requested path is outside the authorized source whitelist"
            )
        return normalized

    def read_text(
        self,
        raw_path: str,
        *,
        deadline: float | None = None,
        max_remaining_scan_bytes: int | None = None,
    ) -> tuple[str, str, int]:
        """Return (normalized_rel_path, utf8_text, byte_len) for an authorized file."""
        if deadline is not None:
            self.check_deadline(deadline)
        normalized = self.normalize_allowed_path(raw_path)
        data = safe_read_file_bytes(
            self.staging_dir,
            normalized,
            allowed_files=self.accessible_files,
            max_bytes=self.max_file_bytes,
            max_remaining_scan_bytes=max_remaining_scan_bytes,
            reject_binary=True,
        )
        return normalized, data.decode("utf-8", errors="replace"), len(data)

    def filter_accessible_files(
        self,
        *,
        subdir: str | None = None,
        pattern: str = "*",
    ) -> list[str]:
        prefix = ""
        if subdir is not None and subdir.strip() not in {"", "."}:
            prefix = normalize_relative_posix(subdir) + "/"
        cleaned_pattern = (pattern or "*.py").strip() or "*.py"
        matched: list[str] = []
        for rel in self.sorted_files:
            if prefix and not rel.startswith(prefix):
                continue
            name = rel.rsplit("/", 1)[-1]
            if fnmatch.fnmatch(rel, cleaned_pattern) or fnmatch.fnmatch(name, cleaned_pattern):
                matched.append(rel)
        return matched

    def truncate_output(self, text: str) -> BoundedTextResult:
        if len(text) <= self.max_output_chars:
            return BoundedTextResult(text=text, truncated=False)
        suffix = "\n... [truncated to tool output limit]"
        keep = max(0, self.max_output_chars - len(suffix))
        return BoundedTextResult(text=text[:keep] + suffix, truncated=True)
