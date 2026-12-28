"""Versioned mutable artifact loaders and SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .languages import (
    DEFAULT_PYTHON_RULE_RELATIVE_PATH,
    ResolvedLanguage,
    get_language_profile,
)
from .models import RuleManifest, json_sha256

DEFAULT_RULE_RELATIVE_PATH = DEFAULT_PYTHON_RULE_RELATIVE_PATH
DEFAULT_PLAYBOOK_RELATIVE_PATHS: dict[str, Path] = {
    "prefilter": Path("artifacts/playbooks/prefilter_v1.md"),
    "critic": Path("artifacts/playbooks/critic_v1.md"),
}


def default_rule_path_for_language(language: ResolvedLanguage) -> Path:
    """Return the default mutable rule bundle path for the resolved language."""
    return get_language_profile(language).default_rule_rel_path


_LIST_SECTIONS = ("entrypoints",)
_DICT_LIST_SECTIONS = ("sources", "sinks", "sanitizers")


class ArtifactValidationError(ValueError):
    """Raised when a mutable rule or playbook artifact fails structural validation."""


@dataclass(frozen=True, slots=True)
class RuleBundle:
    """Validated, normalized YASA rule bundle and its manifest."""

    manifest: RuleManifest
    merged_rules: list[dict[str, Any]]

    def to_json(self) -> str:
        return json.dumps(self.merged_rules, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True, slots=True)
class PlaybookBundle:
    """Loaded playbook templates and deterministic SHA-256 digests."""

    texts: dict[str, str]
    hashes: dict[str, str]


def _sha256_text(text: str) -> str:
    normalized = text.replace("\r\n", "\n").encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


def _validate_rule_entry(entry: object, *, path: Path, index: int) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ArtifactValidationError(
            f"Rule file {path}: entry[{index}] must be a JSON object, got {type(entry).__name__}"
        )

    checker_ids = entry.get("checkerIds")
    if (
        not isinstance(checker_ids, list)
        or not checker_ids
        or not all(isinstance(cid, str) and cid.strip() for cid in checker_ids)
    ):
        raise ArtifactValidationError(
            f"Rule file {path}: entry[{index}] missing valid non-empty 'checkerIds' string list"
        )

    for section in _LIST_SECTIONS:
        if section in entry and not isinstance(entry[section], list):
            raise ArtifactValidationError(
                f"Rule file {path}: entry[{index}] field '{section}' must be a list"
            )

    for section in _DICT_LIST_SECTIONS:
        if section not in entry:
            continue
        sec_val = entry[section]
        if not isinstance(sec_val, dict) or not all(
            isinstance(k, str) and isinstance(v, list) for k, v in sec_val.items()
        ):
            raise ArtifactValidationError(
                f"Rule file {path}: entry[{index}] field '{section}' must be an object of lists"
            )

    return entry


def _append_unique(target: list[Any], items: Sequence[Any]) -> None:
    seen = {json_sha256(item) for item in target}
    for item in items:
        digest = json_sha256(item)
        if digest not in seen:
            seen.add(digest)
            target.append(item)


def load_rule_bundle(
    rule_paths: Sequence[str | Path],
    *,
    base_dir: Path | None = None,
) -> RuleBundle:
    """Load, validate, and merge one or more YASA JSON rule files."""
    if not rule_paths:
        raise ArtifactValidationError("At least one rule file path is required")

    merged_by_checkers: dict[tuple[str, ...], dict[str, Any]] = {}
    recorded_files: list[str] = []

    for raw_path in rule_paths:
        path = Path(raw_path).expanduser()
        if not path.is_absolute() and base_dir is not None:
            path = base_dir / path
        if not path.is_file():
            raise ArtifactValidationError(f"Rule file not found: {path}")

        try:
            raw_text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ArtifactValidationError(f"Failed to read rule file {path}: {exc}") from exc

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ArtifactValidationError(
                f"Invalid JSON in rule file {path} at line {exc.lineno}, col {exc.colno}: {exc.msg}"
            ) from exc

        if isinstance(parsed, dict):
            entries = [parsed]
        elif isinstance(parsed, list) and parsed:
            entries = parsed
        else:
            raise ArtifactValidationError(
                f"Rule file {path}: top-level JSON must be a non-empty list or object"
            )

        for idx, raw_entry in enumerate(entries):
            entry = _validate_rule_entry(raw_entry, path=path, index=idx)
            checker_key = tuple(dict.fromkeys(cid.strip() for cid in entry["checkerIds"]))
            bucket = merged_by_checkers.get(checker_key)
            if bucket is None:
                bucket = {
                    "checkerIds": list(checker_key),
                    "entrypoints": [],
                    "sources": {},
                    "sinks": {},
                    "sanitizers": {},
                }
                merged_by_checkers[checker_key] = bucket

            for section in _LIST_SECTIONS:
                if section in entry:
                    _append_unique(bucket[section], entry[section])

            for section in _DICT_LIST_SECTIONS:
                if section not in entry:
                    continue
                for group_name, group_items in entry[section].items():
                    target_list = bucket[section].setdefault(group_name, [])
                    _append_unique(target_list, group_items)

            for extra_key, extra_val in entry.items():
                if extra_key in {"checkerIds", *_LIST_SECTIONS, *_DICT_LIST_SECTIONS}:
                    continue
                bucket[extra_key] = extra_val

        recorded_files.append(str(raw_path))

    merged_rules = [merged_by_checkers[key] for key in sorted(merged_by_checkers)]
    manifest = RuleManifest(
        rule_files=recorded_files,
        rule_bundle_hash=json_sha256(merged_rules),
    )
    return RuleBundle(manifest=manifest, merged_rules=merged_rules)


def load_playbooks(
    playbook_paths: dict[str, str | Path] | None = None,
    *,
    base_dir: Path | None = None,
) -> PlaybookBundle:
    """Load playbook Markdown templates and compute deterministic SHA-256 digests."""
    resolved_map = playbook_paths or DEFAULT_PLAYBOOK_RELATIVE_PATHS
    if not resolved_map:
        raise ArtifactValidationError("At least one playbook path is required")

    texts: dict[str, str] = {}
    hashes: dict[str, str] = {}

    for stage in sorted(resolved_map):
        raw_path = Path(resolved_map[stage]).expanduser()
        path = (
            base_dir / raw_path
            if (not raw_path.is_absolute() and base_dir is not None)
            else raw_path
        )
        if not path.is_file():
            raise ArtifactValidationError(f"Playbook '{stage}' not found: {path}")
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ArtifactValidationError(
                f"Failed to read playbook '{stage}' at {path}: {exc}"
            ) from exc
        if not content.strip():
            raise ArtifactValidationError(f"Playbook '{stage}' at {path} is empty")
        texts[stage] = content
        hashes[stage] = _sha256_text(content)

    return PlaybookBundle(texts=texts, hashes=hashes)
