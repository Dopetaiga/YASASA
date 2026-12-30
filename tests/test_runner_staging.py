"""Tests for physical read-only staging view and symlink/boundary isolation."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from yasasa.runner.staging import compute_directory_fingerprint, create_staging_view


def _seed_sample_repo(repo: Path) -> None:
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "def test_ok():\n    assert True\n", encoding="utf-8"
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "guide.md").write_text("# guide\n", encoding="utf-8")
    (repo / ".git").mkdir()
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".yasa-cache").mkdir()
    (repo / ".yasa-cache" / "gateway_cache.db").write_text("dummy", encoding="utf-8")


def test_default_exclusions_and_physical_copy_without_mutating_target(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _seed_sample_repo(repo)
    before = compute_directory_fingerprint(repo)

    with create_staging_view(repo) as staging:
        assert list(staging.file_manifest) == ["src/app.py"]
        assert "tests" in staging.excluded_dirs
        assert ".git" in staging.excluded_dirs
        assert ".yasa-cache" in staging.excluded_dirs
        staged_file = staging.staging_dir / "src" / "app.py"
        assert staged_file.is_file()
        assert not staged_file.is_symlink()
        # Mutating staging never affects original repo
        staged_file.write_text("# modified in staging\n", encoding="utf-8")
        assert staging.resolve_to_relative(str(staged_file)) == "src/app.py"
        assert staging.resolve_to_relative("src/app.py") == "src/app.py"
        assert staging.resolve_to_relative("/etc/passwd") is None
        assert staging.resolve_to_relative("../repo/src/app.py") is None

    assert not staging.staging_dir.exists()
    assert compute_directory_fingerprint(repo) == before


def test_override_exclusions_still_enforces_git_and_cache(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _seed_sample_repo(repo)

    with create_staging_view(repo, excluded_dirs=(), include_subdirs=["tests", "src"]) as staging:
        assert sorted(staging.file_manifest) == ["src/app.py", "tests/test_app.py"]
        assert ".git" in staging.excluded_dirs
        assert ".yasa-cache" in staging.excluded_dirs
        assert not (staging.staging_dir / ".git").exists()
        assert not (staging.staging_dir / ".yasa-cache").exists()


def test_rejects_output_or_cache_inside_target(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _seed_sample_repo(repo)

    with pytest.raises(ValueError, match="output_dir"):
        create_staging_view(repo, output_dir=repo / "reports")

    with pytest.raises(ValueError, match="cache_path"):
        create_staging_view(repo, cache_path=repo / "cache.db")


def test_skips_out_of_root_broken_and_cyclic_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "real.py").write_text("x = 1\n", encoding="utf-8")

    os.symlink(outside, repo / "src" / "escape.py")
    os.symlink(repo / "src" / "nonexistent.py", repo / "src" / "broken.py")
    os.symlink(repo / "src", repo / "src" / "loop_dir")
    os.symlink(repo / "src" / "real.py", repo / "src" / "internal_link.py")

    before = compute_directory_fingerprint(repo)
    with create_staging_view(repo) as staging:
        assert staging.skipped_symlinks == {
            "src/broken.py": "broken_symlink",
            "src/escape.py": "out_of_root_symlink",
            "src/loop_dir": "cyclic_symlink",
        }
        assert sorted(staging.file_manifest) == ["src/internal_link.py", "src/real.py"]
        # In-repo symlink is in YASA scan manifest, but EXCLUDED from model_accessible_files.
        assert staging.model_accessible_files == frozenset({"src/real.py"})
        assert staging.model_excluded_reasons["src/internal_link.py"] == "symlink_origin"
        copied_link = staging.staging_dir / "src" / "internal_link.py"
        assert copied_link.is_file()
        assert not copied_link.is_symlink()

    assert compute_directory_fingerprint(repo) == before


def test_model_accessible_whitelist_excludes_sensitive_hidden_dir_symlinks_and_oversized(
    tmp_path: Path,
) -> None:
    from yasasa.runner import ACCESS_POLICY_VERSION, MODEL_ACCESS_MAX_BYTES, validate_output_dir
    from yasasa.runner.staging import DEFAULT_EXCLUDED_DIRS

    assert ACCESS_POLICY_VERSION == "model_access_v3"
    for kept_dir in ("scripts", "bin", "cli"):
        assert kept_dir not in DEFAULT_EXCLUDED_DIRS

    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "pkg_real").mkdir(parents=True)
    (repo / ".hidden").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "secrets").mkdir(parents=True)

    # Allowed ordinary business source files (relying on redaction_v4 content redaction)
    (repo / "app" / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "app" / "token.py").write_text("TOKEN = 'abc'\n", encoding="utf-8")
    (repo / "app" / "credentials.py").write_text("PW = 'xyz'\n", encoding="utf-8")
    (repo / "app" / "secret_store.py").write_text("S = 'val'\n", encoding="utf-8")
    (repo / "app" / "password_utils.py").write_text("def hash_pw(p): return p\n", encoding="utf-8")
    (repo / "app" / "secrets.py").write_text("TOKEN='abc'\n", encoding="utf-8")
    (repo / "pkg_real" / "mod.py").write_text("y = 2\n", encoding="utf-8")

    # Allowed read-only non-sensitive configs (including narrow .github/workflows exception)
    (repo / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
    (repo / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
    (repo / "setup.cfg").write_text("[metadata]\nname = demo\n", encoding="utf-8")
    (repo / "next.config.mjs").write_text("export default {}\n", encoding="utf-8")
    (repo / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
    (repo / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "lint.yaml").write_text("name: Lint\n", encoding="utf-8")

    # Blocked: symlinks, hidden paths, keys/certs/env, sensitive/prod/local configs, oversized
    (repo / "app" / "linked_pkg").symlink_to(repo / "pkg_real")
    (repo / ".github" / "workflows" / "link.yml").symlink_to(
        repo / ".github" / "workflows" / "ci.yml"
    )
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (repo / ".env.local").write_text("SECRET=2\n", encoding="utf-8")
    (repo / "app" / "private.pem").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    (repo / "app" / "server.key").write_text("keydata\n", encoding="utf-8")
    (repo / "app" / "id_rsa").write_text("rsakey\n", encoding="utf-8")
    (repo / "app" / "cert.p12").write_text("p12\n", encoding="utf-8")
    (repo / ".npmrc").write_text("//reg/:_authToken=x\n", encoding="utf-8")
    (repo / ".hidden" / "sneaky.py").write_text("z = 3\n", encoding="utf-8")
    (repo / ".github" / "secrets" / "ci.yml").write_text("name: Bad\n", encoding="utf-8")
    (repo / ".github" / "workflows" / ".env.yml").write_text("A: 1\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "deploy-prod.yml").write_text(
        "name: Prod\n", encoding="utf-8"
    )
    (repo / "docker-compose.prod.yml").write_text("services: {}\n", encoding="utf-8")
    (repo / "docker-compose.local.yml").write_text("services: {}\n", encoding="utf-8")
    (repo / "next.config.prod.js").write_text("module.exports = {}\n", encoding="utf-8")
    (repo / "next.config.env").write_text("KEY=1\n", encoding="utf-8")
    (repo / "next.config.staging").write_text("KEY=2\n", encoding="utf-8")
    (repo / "vite.config.env").write_text("KEY=3\n", encoding="utf-8")
    (repo / "vite.config.local.ts").write_text("export default {}\n", encoding="utf-8")
    (repo / "app" / "huge.py").write_text("a" * (MODEL_ACCESS_MAX_BYTES + 10), encoding="utf-8")

    expected_allowed = frozenset(
        {
            "app/ok.py",
            "app/token.py",
            "app/credentials.py",
            "app/secret_store.py",
            "app/password_utils.py",
            "app/secrets.py",
            "pkg_real/mod.py",
            "package.json",
            "tsconfig.json",
            "pyproject.toml",
            "setup.cfg",
            "next.config.mjs",
            "vite.config.ts",
            "docker-compose.yml",
            ".github/workflows/ci.yml",
            ".github/workflows/lint.yaml",
        }
    )

    with create_staging_view(repo) as staging:
        assert staging.model_accessible_files == expected_allowed
        assert staging.model_excluded_reasons["app/linked_pkg/mod.py"] == "symlink_origin"
        assert staging.model_excluded_reasons[".github/workflows/link.yml"] == "symlink_origin"
        assert staging.model_excluded_reasons[".env"] == "hidden_path"
        assert staging.model_excluded_reasons[".env.local"] == "hidden_path"
        assert staging.model_excluded_reasons["app/private.pem"] == "sensitive_filename"
        assert staging.model_excluded_reasons["app/server.key"] == "sensitive_filename"
        assert staging.model_excluded_reasons["app/id_rsa"] == "sensitive_filename"
        assert staging.model_excluded_reasons["app/cert.p12"] == "sensitive_filename"
        assert staging.model_excluded_reasons[".npmrc"] == "hidden_path"
        assert staging.model_excluded_reasons[".hidden/sneaky.py"] == "hidden_path"
        assert staging.model_excluded_reasons[".github/secrets/ci.yml"] == "hidden_path"
        assert staging.model_excluded_reasons[".github/workflows/.env.yml"] == "hidden_path"
        assert (
            staging.model_excluded_reasons[".github/workflows/deploy-prod.yml"]
            == "sensitive_filename"
        )
        assert staging.model_excluded_reasons["docker-compose.prod.yml"] == "sensitive_filename"
        assert staging.model_excluded_reasons["docker-compose.local.yml"] == "sensitive_filename"
        assert staging.model_excluded_reasons["next.config.prod.js"] == "non_python_file"
        assert staging.model_excluded_reasons["next.config.env"] == "non_python_file"
        assert staging.model_excluded_reasons["next.config.staging"] == "non_python_file"
        assert staging.model_excluded_reasons["vite.config.env"] == "non_python_file"
        assert staging.model_excluded_reasons["vite.config.local.ts"] == "non_python_file"
        assert staging.model_excluded_reasons["app/huge.py"] == "exceeds_size_limit"

    link_out = tmp_path / "out_link"
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    link_out.symlink_to(real_out)
    with pytest.raises(ValueError, match="symlink"):
        validate_output_dir(link_out, repo)
    with pytest.raises(ValueError, match="outside"):
        validate_output_dir(repo / "sub_out", repo)
    assert validate_output_dir(real_out, repo) == real_out.resolve()
