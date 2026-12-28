"""Offline validation for benchmarks/real_cve_pairs_v1/ (14 multi-file Python + JS/TS pairs)."""

from __future__ import annotations

from pathlib import Path

from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.rsi.agent_patcher import verify_manifest_train_holdout_isolation
from yasa_agent.security import contains_unredacted_credential

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCH_ROOT = REPO_ROOT / "benchmarks" / "real_cve_pairs_v1"


def test_real_cve_pairs_v1_manifest_structure_languages_and_isolation() -> None:
    loaded = load_benchmark_manifest(BENCH_ROOT / "manifest.yaml")
    loaded_again = load_benchmark_manifest(BENCH_ROOT / "manifest.yaml")
    assert loaded.dataset_fingerprint == loaded_again.dataset_fingerprint
    assert loaded.manifest.dataset_name == "real_cve_pairs_v1"

    cases = loaded.manifest.cases
    assert len(cases) == 14
    train_cases = [c for c in cases if c.split == "train"]
    holdout_cases = [c for c in cases if c.split == "holdout"]
    assert len(train_cases) == 10
    assert len(holdout_cases) == 4

    py_cases = [c for c in cases if c.language == "python"]
    jsts_cases = [c for c in cases if c.language in {"javascript", "typescript"}]
    assert len(py_cases) == 7
    assert len(jsts_cases) == 7

    # Mandatory Train/Holdout source isolation passes cleanly
    verify_manifest_train_holdout_isolation(loaded)

    # Every case has multi-file structure (>= 4 files), valid target_file & target_lines, 0 secrets
    for case in cases:
        for ref in (case.pre_patch_ref, case.post_patch_ref):
            case_dir = BENCH_ROOT / ref
            assert case_dir.is_dir(), f"Missing {case_dir}"
            src_files = [p for p in case_dir.rglob("*") if p.is_file()]
            assert len(src_files) >= 4, f"{case.case_id} ({ref}) should be multi-file"
            target_file = case_dir / case.target_file
            assert target_file.is_file(), f"Missing target_file {target_file}"
            for fp in src_files:
                text = fp.read_text(encoding="utf-8")
                assert not contains_unredacted_credential(text), f"Credential pattern in {fp}"
        pre_lines = (
            (BENCH_ROOT / case.pre_patch_ref / case.target_file)
            .read_text(encoding="utf-8")
            .splitlines()
        )
        lo, hi = case.target_lines
        assert 1 <= lo <= hi <= len(pre_lines), f"Invalid target_lines for {case.case_id}"


def test_real_git_manifest_template_and_legacy_offline_mvp_compatibility() -> None:
    template = load_benchmark_manifest(BENCH_ROOT / "real_git_manifest.example.yaml")
    assert len(template.manifest.cases) == 2
    assert all(c.source_kind == "git_commit" for c in template.manifest.cases)

    # Legacy benchmarks/offline_mvp_pairs/manifest.yaml omits `language` -> defaults to "python"
    legacy = load_benchmark_manifest(
        REPO_ROOT / "benchmarks" / "offline_mvp_pairs" / "manifest.yaml"
    )
    assert len(legacy.manifest.cases) == 10
    assert all(c.language == "python" for c in legacy.manifest.cases)
