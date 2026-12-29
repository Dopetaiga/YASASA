"""Stage 0 dedicated allowlisted project manifest reader.

Does not modify StagingView.model_accessible_files or ACCESS_POLICY_VERSION.
"""

from __future__ import annotations

import fnmatch
import json
import os
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_MANIFEST_FILE_BYTES = 65_536
MAX_MANIFEST_SCAN_BYTES = 262_144
MAX_MANIFEST_OUTPUT_CHARS = 4_000
MAX_MANIFEST_LIST_ITEMS = 40

ALLOWED_MANIFEST_BASENAMES: frozenset[str] = frozenset(
    {
        # Python
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "poetry.lock",
        # JS/TS
        "package.json",
        "tsconfig.json",
        "jsconfig.json",
        # Reserved for future Go/Java/PHP/Rust adapters
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "Cargo.toml",
    }
)

_SENSITIVE_BASENAME_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*secret*",
    "*credential*",
    "*passwd*",
    "*password*",
    "*token*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
)


def is_allowed_manifest_basename(name: str) -> bool:
    """Case-sensitive allowlist match for non-hidden, non-sensitive manifest filenames."""
    if not name or name.startswith(".") or "/" in name or "\\" in name or "\x00" in name:
        return False
    lower = name.lower()
    for pat in _SENSITIVE_BASENAME_PATTERNS:
        if fnmatch.fnmatch(lower, pat):
            return False
    if name in ALLOWED_MANIFEST_BASENAMES:
        return True
    if name.startswith("requirements-") and name.endswith(".txt") and len(name) > 17:
        return True
    return False


def discover_manifest_files(
    staging_dir: Path,
    *,
    skipped_symlinks: Collection[str] = (),
    model_excluded_reasons: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """Discover allowed manifest files inside staging_dir without touching symlinks/hidden dirs."""
    root = staging_dir.resolve()
    skipped_set = frozenset(skipped_symlinks)
    excluded_reasons = model_excluded_reasons or {}
    found: list[str] = []

    for current, dirnames, filenames in os.walk(root, followlinks=False):
        cur_path = Path(current)
        rel_cur = Path(".") if cur_path == root else cur_path.relative_to(root)

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname.startswith("."):
                continue
            dpath = cur_path / dname
            if dpath.is_symlink():
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if not is_allowed_manifest_basename(fname):
                continue
            fpath = cur_path / fname
            if fpath.is_symlink():
                continue
            rel_posix = (Path(fname) if rel_cur == Path(".") else rel_cur / fname).as_posix()
            if rel_posix in skipped_set:
                continue
            if excluded_reasons.get(rel_posix) == "symlink_origin":
                continue
            found.append(rel_posix)

    return tuple(sorted(found))


def get_read_project_manifest_schema() -> dict[str, Any]:
    """OpenAI Chat Completions tool schema for Stage 0 read_project_manifest."""
    return {
        "type": "function",
        "function": {
            "name": "read_project_manifest",
            "description": (
                "Read an allowlisted project manifest file (e.g., pyproject.toml, "
                "requirements.txt, package.json, tsconfig.json, go.mod) to discover "
                "frameworks and HTTP/IO dependencies. Rejects .env, secrets, configs, "
                "symlinks, and files over 64 KiB."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "file_path": {
                        "type": "string",
                        "description": "Relative POSIX path of an allowlisted manifest file.",
                    }
                },
                "required": ["file_path"],
            },
        },
    }


@dataclass(frozen=True, slots=True)
class ManifestReadResult:
    ok: bool
    status_code: str
    observation_json: str
    target_path: str | None
    truncated: bool
    byte_count: int


class ProjectManifestReader:
    """Bounded, redacted, TOCTOU-resistant reader for Stage 0 allowlisted manifests."""

    def __init__(
        self,
        staging_dir: Path,
        allowed_manifests: Collection[str],
        *,
        max_file_bytes: int = MAX_MANIFEST_FILE_BYTES,
        max_scan_bytes: int = MAX_MANIFEST_SCAN_BYTES,
        max_output_chars: int = MAX_MANIFEST_OUTPUT_CHARS,
    ) -> None:
        self.staging_dir = staging_dir.resolve()
        self.allowed_manifests: frozenset[str] = frozenset(allowed_manifests)
        self.sorted_manifests: tuple[str, ...] = tuple(sorted(self.allowed_manifests))
        self.max_file_bytes = max_file_bytes
        self.max_scan_bytes = max_scan_bytes
        self.max_output_chars = max_output_chars
        self._bytes_read = 0

    @property
    def bytes_read(self) -> int:
        return self._bytes_read

    def _encode_error(self, status_code: str, message: str) -> ManifestReadResult:
        obs = json.dumps(
            {
                "ok": False,
                "status_code": status_code,
                "message": message,
                "truncated": False,
            },
            ensure_ascii=False,
        )
        return ManifestReadResult(
            ok=False,
            status_code=status_code,
            observation_json=obs,
            target_path=None,
            truncated=False,
            byte_count=0,
        )

    def read_manifest(
        self,
        raw_path: object,
        *,
        redact_text: Callable[[str], str],
    ) -> ManifestReadResult:
        """Read an allowlisted manifest file; RedactionError always propagates."""
        if not isinstance(raw_path, str):
            return self._encode_error("INVALID_ARGUMENT", "file_path must be a string")

        from ..tools.sandbox import (
            SandboxAccessError,
            normalize_relative_posix,
            safe_read_file_bytes,
        )

        try:
            normalized = normalize_relative_posix(raw_path)
        except SandboxAccessError as exc:
            return self._encode_error(exc.status_code, str(exc))

        parts = normalized.split("/")
        if any(p.startswith(".") for p in parts) or not is_allowed_manifest_basename(parts[-1]):
            return self._encode_error(
                "DENIED_POLICY", "Requested file is not in the manifest allowlist"
            )
        if normalized not in self.allowed_manifests:
            return self._encode_error(
                "DENIED_POLICY", "Requested manifest is not authorized in this snapshot"
            )

        remaining = self.max_scan_bytes - self._bytes_read
        if remaining <= 0:
            return self._encode_error(
                "SCAN_BUDGET_EXCEEDED",
                "Cumulative Stage 0 manifest scan byte budget exceeded",
            )

        try:
            data = safe_read_file_bytes(
                self.staging_dir,
                normalized,
                allowed_files=self.allowed_manifests,
                max_bytes=self.max_file_bytes,
                max_remaining_scan_bytes=remaining,
                reject_binary=True,
            )
        except SandboxAccessError as exc:
            return self._encode_error(exc.status_code, str(exc))

        self._bytes_read += len(data)
        text = data.decode("utf-8", errors="replace")
        # RedactionError propagates Fail-Closed immediately!
        redacted_text = redact_text(text)
        redacted_path = redact_text(normalized)

        truncated = False
        payload: dict[str, Any] = {
            "ok": True,
            "status_code": "OK",
            "file_path": redacted_path,
            "bytes": len(data),
            "truncated": False,
            "content": redacted_text,
        }
        encoded = json.dumps(payload, ensure_ascii=False)
        if len(encoded) > self.max_output_chars:
            truncated = True
            payload["truncated"] = True
            payload["status_code"] = "TRUNCATED"
            lo, hi = 0, len(redacted_text)
            while lo < hi:
                mid = (lo + hi + 1) // 2
                payload["content"] = redacted_text[:mid]
                if len(json.dumps(payload, ensure_ascii=False)) <= self.max_output_chars:
                    lo = mid
                else:
                    hi = mid - 1
            payload["content"] = redacted_text[:lo]
            encoded = json.dumps(payload, ensure_ascii=False)

        return ManifestReadResult(
            ok=True,
            status_code="TRUNCATED" if truncated else "OK",
            observation_json=encoded,
            target_path=redacted_path,
            truncated=truncated,
            byte_count=len(data),
        )
