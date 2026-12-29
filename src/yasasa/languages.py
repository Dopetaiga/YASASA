"""Immutable multi-language registry and deterministic language detection."""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

LanguageChoice = Literal["auto", "python", "javascript"]
ResolvedLanguage = Literal["python", "javascript"]

DEFAULT_PYTHON_RULE_RELATIVE_PATH = Path("artifacts/rules/python_mvp_cwe.json")
DEFAULT_JS_TS_RULE_RELATIVE_PATH = Path("artifacts/rules/js_ts_mvp_cwe.json")

_ALWAYS_EXCLUDED = (".git", ".yasa-cache")


@dataclass(frozen=True, slots=True)
class LanguageProfile:
    """Immutable descriptor for a supported YASA target language."""

    name: ResolvedLanguage
    yasa_language: str
    default_checker_id: str
    requires_uast4py: bool
    default_rule_rel_path: Path
    source_extensions: frozenset[str]


PYTHON_PROFILE = LanguageProfile(
    name="python",
    yasa_language="python",
    default_checker_id="taint_flow_python_input",
    requires_uast4py=True,
    default_rule_rel_path=DEFAULT_PYTHON_RULE_RELATIVE_PATH,
    source_extensions=frozenset({".py"}),
)

JAVASCRIPT_PROFILE = LanguageProfile(
    name="javascript",
    yasa_language="javascript",
    default_checker_id="taint_flow_js_input",
    requires_uast4py=False,
    default_rule_rel_path=DEFAULT_JS_TS_RULE_RELATIVE_PATH,
    source_extensions=frozenset({".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}),
)

LANGUAGE_PROFILES: dict[ResolvedLanguage, LanguageProfile] = {
    "python": PYTHON_PROFILE,
    "javascript": JAVASCRIPT_PROFILE,
}


def normalize_language_choice(raw: str) -> LanguageChoice:
    """Normalize CLI/config language aliases ('typescript'/'ts'/'js' -> 'javascript')."""
    cleaned = raw.strip().lower()
    if cleaned == "auto":
        return "auto"
    if cleaned in {"python", "py"}:
        return "python"
    if cleaned in {"javascript", "typescript", "js", "ts", "jsts", "js/ts"}:
        return "javascript"
    raise ValueError(
        f"Unsupported language {raw!r}; expected one of: auto, python, javascript, typescript"
    )


def get_language_profile(language: ResolvedLanguage) -> LanguageProfile:
    return LANGUAGE_PROFILES[language]


def _is_excluded_rel(rel_parts: tuple[str, ...], excluded_set: set[str]) -> bool:
    for part in rel_parts:
        if part in excluded_set:
            return True
    rel_joined = "/".join(rel_parts)
    for pattern in excluded_set:
        if "/" in pattern and (rel_joined == pattern or rel_joined.startswith(f"{pattern}/")):
            return True
    return False


def detect_target_language(
    target_dir: Path,
    *,
    excluded_dirs: Sequence[str] = (
        "tests",
        "test",
        "__tests__",
        "docs",
        ".venv",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        ".next",
        "coverage",
    ),
    include_subdirs: Sequence[str] | None = None,
) -> tuple[ResolvedLanguage, dict[str, int]]:
    """Deterministically detect dominant source language without following symlinks."""
    resolved_target = target_dir.expanduser().resolve(strict=False)
    counts: dict[str, int] = {"python": 0, "javascript": 0}
    if not resolved_target.exists() or not resolved_target.is_dir():
        return "python", counts

    excluded_set = {item.strip().strip("/") for item in (*excluded_dirs, *_ALWAYS_EXCLUDED) if item}

    roots: list[tuple[Path, Path]] = []
    if include_subdirs:
        for raw_sub in include_subdirs:
            rel_sub = raw_sub.strip().strip("/")
            if not rel_sub or ".." in Path(rel_sub).parts:
                continue
            cand = (resolved_target / rel_sub).resolve(strict=False)
            if cand.is_relative_to(resolved_target) and cand.exists():
                roots.append((cand, Path(rel_sub)))
    else:
        roots.append((resolved_target, Path(".")))

    def _tally_file(path: Path) -> None:
        ext = path.suffix.lower()
        if ext in PYTHON_PROFILE.source_extensions:
            counts["python"] += 1
        elif ext in JAVASCRIPT_PROFILE.source_extensions:
            counts["javascript"] += 1

    for src_root, rel_root in roots:
        if src_root.is_symlink():
            continue
        if src_root.is_file():
            _tally_file(src_root)
            continue
        for current, dirnames, filenames in os.walk(src_root, followlinks=False):
            cur_path = Path(current)
            rel_cur = (
                rel_root if cur_path == src_root else rel_root / cur_path.relative_to(src_root)
            )
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                d_rel = rel_cur / dname
                if dname.startswith(".") or _is_excluded_rel(d_rel.parts, excluded_set):
                    continue
                if (cur_path / dname).is_symlink():
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs
            for fname in sorted(filenames):
                if fname.startswith("."):
                    continue
                fpath = cur_path / fname
                if fpath.is_symlink():
                    continue
                _tally_file(fpath)

    if counts["javascript"] > counts["python"]:
        return "javascript", counts
    return "python", counts


def resolve_language_profile(
    choice: str,
    target_dir: Path | None = None,
    *,
    excluded_dirs: Sequence[str] = (
        "tests",
        "test",
        "__tests__",
        "docs",
        ".venv",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
        ".next",
        "coverage",
    ),
    include_subdirs: Sequence[str] | None = None,
) -> tuple[LanguageProfile, dict[str, int]]:
    """Resolve user/config language choice to a concrete LanguageProfile."""
    normalized = normalize_language_choice(choice)
    if normalized != "auto":
        return get_language_profile(normalized), {}
    if target_dir is None:
        return PYTHON_PROFILE, {}
    detected, counts = detect_target_language(
        target_dir,
        excluded_dirs=excluded_dirs,
        include_subdirs=include_subdirs,
    )
    return get_language_profile(detected), counts
