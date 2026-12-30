"""Unit tests for Stage 0 allowlisted manifest reader (yasasa.recon.manifest)."""

from __future__ import annotations

from pathlib import Path

import pytest

from yasasa.recon.manifest import (
    MAX_MANIFEST_FILE_BYTES,
    MAX_MANIFEST_SCAN_BYTES,
    ProjectManifestReader,
    discover_manifest_files,
)
from yasasa.runner.staging import ACCESS_POLICY_VERSION, create_staging_view
from yasasa.security import RedactionError


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "config").mkdir(parents=True)
    (repo / "app").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "demo"\ndependencies = ["httpx"]\n')
    (repo / "package.json").write_text('{"name":"demo","dependencies":{"axios":"1.0.0"}}\n')
    (repo / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n")
    (repo / "requirements-dev.txt").write_text("pytest==8.0.0\n")
    (repo / ".env").write_text("OPENAI_API_KEY=sk-top-secret-123456\n")
    (repo / "config" / "secrets.yaml").write_text("api_key: super-secret\n")
    (repo / "app" / "main.py").write_text("import httpx\n")
    (repo / "linked.py").symlink_to(repo / "app" / "main.py")
    (repo / "linked_manifest").mkdir()
    (repo / "linked_manifest" / "requirements.txt").symlink_to(repo / "requirements-dev.txt")
    return repo


def test_allows_only_whitelisted_non_symlink_manifests_without_touching_access_policy(
    tmp_path: Path,
) -> None:
    from yasasa.recon.manifest import is_allowed_manifest_basename

    repo = _make_repo(tmp_path)
    with create_staging_view(repo) as staging:
        # model_access_v3 allows non-sensitive pyproject.toml/package.json while keeping go.mod
        # exclusive to Stage 0 manifest discovery.
        assert ACCESS_POLICY_VERSION == "model_access_v3"
        assert "pyproject.toml" in staging.model_accessible_files
        assert "package.json" in staging.model_accessible_files
        assert "go.mod" not in staging.model_accessible_files
        assert "app/main.py" in staging.model_accessible_files
        assert not is_allowed_manifest_basename("requirements-secret.txt")
        assert not is_allowed_manifest_basename("requirements-prod.txt")
        assert not is_allowed_manifest_basename("requirements-local.txt")

        manifests = discover_manifest_files(
            staging.staging_dir,
            skipped_symlinks=staging.skipped_symlinks,
            model_excluded_reasons=staging.model_excluded_reasons,
        )
        assert "pyproject.toml" in manifests
        assert "package.json" in manifests
        assert "go.mod" in manifests
        assert "requirements-dev.txt" in manifests
        assert ".env" not in manifests
        assert "config/secrets.yaml" not in manifests
        assert "linked.py" not in manifests
        assert "linked_manifest/requirements.txt" not in manifests

        reader = ProjectManifestReader(staging.staging_dir, manifests)
        for allowed in ("pyproject.toml", "package.json", "go.mod", "requirements-dev.txt"):
            res = reader.read_manifest(allowed, redact_text=lambda s: s)
            assert res.ok is True
            assert res.status_code == "OK"

        for denied in (
            ".env",
            "config/secrets.yaml",
            "linked.py",
            "linked_manifest/requirements.txt",
            "../etc/passwd",
            "/etc/passwd",
        ):
            res = reader.read_manifest(denied, redact_text=lambda s: s)
            assert res.ok is False
            assert res.status_code == "DENIED_POLICY"


def test_manifest_size_limits_and_redaction_fail_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('name = "ok"\n')
    (repo / "poetry.lock").write_text("a" * (MAX_MANIFEST_FILE_BYTES + 10))
    for i in range(6):
        sub = repo / f"pkg{i}"
        sub.mkdir()
        (sub / "requirements.txt").write_text("x" * 60_000)

    with create_staging_view(repo) as staging:
        manifests = discover_manifest_files(
            staging.staging_dir,
            skipped_symlinks=staging.skipped_symlinks,
            model_excluded_reasons=staging.model_excluded_reasons,
        )
        reader = ProjectManifestReader(staging.staging_dir, manifests)

        big = reader.read_manifest("poetry.lock", redact_text=lambda s: s)
        assert big.ok is False
        assert big.status_code == "EXCEEDS_SIZE_LIMIT"

        # Cumulative scan cap 256 KiB (60_000 * 4 = 240_000 OK; 5th exceeds 262_144)
        for i in range(4):
            ok_res = reader.read_manifest(f"pkg{i}/requirements.txt", redact_text=lambda s: s)
            assert ok_res.ok is True
        over = reader.read_manifest("pkg4/requirements.txt", redact_text=lambda s: s)
        assert over.ok is False
        assert over.status_code == "SCAN_BUDGET_EXCEEDED"
        assert reader.bytes_read <= MAX_MANIFEST_SCAN_BYTES

        # RedactionError must propagate immediately
        def boom(_s: str) -> str:
            raise RedactionError("redaction failed")

        fresh = ProjectManifestReader(staging.staging_dir, manifests)
        with pytest.raises(RedactionError):
            fresh.read_manifest("pyproject.toml", redact_text=boom)
