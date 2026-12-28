"""Tests for benchmark manifest loading, 70/30 split lock, and deterministic fingerprints."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from yasa_agent.eval.dataset import DatasetConfigError, load_benchmark_manifest

REPO_ROOT = Path(__file__).resolve().parent.parent
OFFLINE_MANIFEST = REPO_ROOT / "benchmarks" / "offline_mvp_pairs" / "manifest.yaml"
CVE_TEMPLATE = REPO_ROOT / "benchmarks" / "python_cve_pairs.yaml"


def test_load_bundled_offline_7_3_manifest_and_template() -> None:
    loaded = load_benchmark_manifest(OFFLINE_MANIFEST)
    assert loaded.manifest.dataset_name == "offline_mvp_pairs"
    assert len(loaded.manifest.cases) == 10
    assert len(loaded.train_cases) == 7
    assert len(loaded.holdout_cases) == 3
    assert len(loaded.dataset_fingerprint) == 64

    cwes = {c.cwe_tag for c in loaded.manifest.cases}
    assert "CWE-78:CommandInjection" in cwes
    assert "CWE-22:PathTraversal" in cwes
    assert "CWE-918:SSRF" in cwes
    assert "train-engine-parse-gap" in loaded.split_by_case_id

    # Fingerprint is deterministic across loads
    again = load_benchmark_manifest(OFFLINE_MANIFEST)
    assert again.dataset_fingerprint == loaded.dataset_fingerprint

    # Public template also validates cleanly
    tpl = load_benchmark_manifest(CVE_TEMPLATE)
    assert len(tpl.train_cases) == 2
    assert len(tpl.holdout_cases) == 1


def test_fingerprint_changes_when_split_changes_and_accepts_json(tmp_path: Path) -> None:
    raw = yaml.safe_load(OFFLINE_MANIFEST.read_text(encoding="utf-8"))
    json_path = tmp_path / "manifest.json"
    json_path.write_text(json.dumps(raw), encoding="utf-8")
    loaded_json = load_benchmark_manifest(json_path)
    loaded_yaml = load_benchmark_manifest(OFFLINE_MANIFEST)
    assert loaded_json.dataset_fingerprint == loaded_yaml.dataset_fingerprint

    # Flipping a case's split alters the fingerprint
    raw["cases"][0]["split"] = "holdout"
    flipped_path = tmp_path / "flipped.json"
    flipped_path.write_text(json.dumps(raw), encoding="utf-8")
    loaded_flipped = load_benchmark_manifest(flipped_path)
    assert loaded_flipped.dataset_fingerprint != loaded_yaml.dataset_fingerprint


@pytest.mark.parametrize(
    ("mutator", "match_text"),
    [
        (lambda d: d["cases"].append(dict(d["cases"][0])), "unique"),
        (
            lambda d: d.__setitem__("cases", [c for c in d["cases"] if c["split"] == "train"]),
            "train and holdout",
        ),
        (lambda d: d["cases"][0].__setitem__("target_lines", [10, 5]), "ascending"),
        (lambda d: d["cases"][0].__setitem__("target_file", "../escape.py"), "relative POSIX"),
        (lambda d: d["cases"][0].__setitem__("target_file", "/etc/passwd"), "relative POSIX"),
    ],
)
def test_invalid_manifests_rejected_with_config_error(
    tmp_path: Path, mutator: object, match_text: str
) -> None:
    raw = yaml.safe_load(OFFLINE_MANIFEST.read_text(encoding="utf-8"))
    mutator(raw)  # type: ignore[operator]
    bad_path = tmp_path / "bad.yaml"
    bad_path.write_text(yaml.safe_dump(raw), encoding="utf-8")

    with pytest.raises(DatasetConfigError, match=match_text):
        load_benchmark_manifest(bad_path)
