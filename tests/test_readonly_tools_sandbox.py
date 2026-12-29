"""Tests for TOCTOU-resistant StagingFileSandbox (Task 2.1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from yasasa.runner import (
    MODEL_ACCESS_MAX_BYTES,
    compute_directory_fingerprint,
    create_staging_view,
)
from yasasa.tools import SandboxAccessError, StagingFileSandbox, safe_read_file_bytes


def test_sandbox_enforces_whitelist_symlinks_traversal_binary_and_size(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "real_pkg").mkdir(parents=True)
    (repo / ".hidden").mkdir(parents=True)

    (repo / "app" / "ok.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (repo / "real_pkg" / "mod.py").write_text("x = 2\n", encoding="utf-8")
    (repo / "app" / "linked_pkg").symlink_to(repo / "real_pkg")
    (repo / "app" / "file_link.py").symlink_to(repo / "app" / "ok.py")
    (repo / ".env").write_text("DB_PASS=super-secret\n", encoding="utf-8")
    (repo / "app" / "secrets.py").write_text("API_KEY='sk-1234567890'\n", encoding="utf-8")
    (repo / "app" / "key.pem").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    (repo / ".hidden" / "app.py").write_text("y = 3\n", encoding="utf-8")
    (repo / "app" / "binary.py").write_bytes(b"def f():\n\x00\x01\x02")
    (repo / "app" / "huge.py").write_text("a" * (MODEL_ACCESS_MAX_BYTES + 1), encoding="utf-8")

    before = compute_directory_fingerprint(repo)

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)

        norm, text, nbytes = sandbox.read_text("app/ok.py")
        assert norm == "app/ok.py"
        assert "return 1" in text
        assert nbytes == len(text.encode("utf-8"))

        # model_access_v3 allows ordinary .py business source files (relying on redaction_v4).
        assert "app/secrets.py" in staging.model_accessible_files

        # Key/cert, hidden, symlink-origin, oversized, and traversal paths MUST be denied
        for blocked in (
            ".env",
            "app/key.pem",
            ".hidden/app.py",
            "app/file_link.py",
            "app/linked_pkg/mod.py",
            "app/huge.py",
            "../repo/app/ok.py",
            "/etc/passwd",
            "app\\ok.py",
        ):
            with pytest.raises(SandboxAccessError) as exc:
                sandbox.read_text(blocked)
            assert exc.value.status_code == "DENIED_POLICY"

        # Binary .py file rejected at read time even though extension is .py
        with pytest.raises(SandboxAccessError) as exc_bin:
            sandbox.read_text("app/binary.py")
        assert exc_bin.value.status_code == "BINARY_FILE_REJECTED"

        # Post-staging TOCTOU symlink swap inside staging_dir is caught by O_NOFOLLOW!
        staged_ok = staging.staging_dir / "app" / "ok.py"
        outside = tmp_path / "outside.py"
        outside.write_text("OUTSIDE = 'LEAK'\n", encoding="utf-8")
        staged_ok.unlink()
        staged_ok.symlink_to(outside)
        with pytest.raises(SandboxAccessError) as exc_toctou:
            safe_read_file_bytes(
                staging.staging_dir,
                "app/ok.py",
                allowed_files=staging.model_accessible_files,
            )
        assert exc_toctou.value.status_code == "DENIED_POLICY"

    assert compute_directory_fingerprint(repo) == before


def test_sandbox_truncation_and_cooperative_timeout(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "long.py").write_text("x = 1\n" * 1000, encoding="utf-8")

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(
            staging.staging_dir,
            staging.model_accessible_files,
            max_output_chars=200,
        )
        res = sandbox.truncate_output("A" * 500)
        assert res.truncated is True
        assert len(res.text) <= 200

        with pytest.raises(SandboxAccessError) as exc_to:
            sandbox.read_text("app/long.py", deadline=0.0)
        assert exc_to.value.status_code == "TIMEOUT"
