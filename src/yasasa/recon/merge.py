"""Deterministic canonical merger for base RuleBundle + validated rule_overlay_v1."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any

from ..artifacts import RuleBundle
from ..models import RuleManifest, json_sha256
from .schemas import RULE_OVERLAY_FILENAME, RuleOverlay


def _canonical_json(item: object) -> str:
    return json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _dedup_and_sort(items: list[Any]) -> list[Any]:
    by_key: dict[str, Any] = {}
    for item in items:
        key = _canonical_json(item)
        if key not in by_key:
            by_key[key] = item
    return [by_key[key] for key in sorted(by_key)]


def _canonical_rule_list(rules: list[Any]) -> list[dict[str, Any]]:
    dumped = [r.model_dump(mode="json") for r in rules]
    return _dedup_and_sort(dumped)


def _normalize_scope_file(raw: str) -> str:
    """Normalize overlay scopeFile/filePath to YASA format ('all' or '/rel/posix/path')."""
    cleaned = raw.strip()
    if not cleaned or cleaned == "all":
        return "all"
    if (
        "\x00" in cleaned
        or "\\" in cleaned
        or ":" in cleaned
        or cleaned.startswith("/")
        or any(part in {"", ".", ".."} for part in cleaned.split("/"))
    ):
        raise ValueError("scopeFile/filePath must be a relative POSIX path or 'all'")
    return f"/{cleaned}"


def _normalize_scope_func(raw: str) -> str:
    """Normalize overlay scopeFunc to YASA format ('all' or function identifier)."""
    cleaned = raw.strip()
    return "all" if not cleaned else cleaned


def compute_rule_overlay_hash(overlay: RuleOverlay) -> str:
    """Compute order-independent semantic SHA-256 hash of a validated rule_overlay_v1.

    Excludes non-semantic metadata (e.g., model_used) while hashing language,
    checker_ids, base_rule_bundle_hash, and canonically sorted rule lists.
    """
    payload = {
        "schema_version": overlay.schema_version,
        "language": overlay.language,
        "checker_ids": sorted(dict.fromkeys(overlay.checker_ids)),
        "base_rule_bundle_hash": overlay.base_rule_bundle_hash,
        "sources": _canonical_rule_list(list(overlay.sources)),
        "sinks": _canonical_rule_list(list(overlay.sinks)),
        "sanitizers": _canonical_rule_list(list(overlay.sanitizers)),
        "entrypoints": _canonical_rule_list(list(overlay.entrypoints)),
    }
    return json_sha256(payload)


@dataclass(frozen=True, slots=True)
class OverlayMergeResult:
    bundle: RuleBundle
    overlay_hash: str
    effective_rule_bundle_hash: str
    skipped_entrypoints: tuple[str, ...] = ()


def merge_rule_overlay(
    base_bundle: RuleBundle,
    overlay: RuleOverlay,
    *,
    include_entrypoints: bool = False,
) -> OverlayMergeResult:
    """Deterministically merge validated rule_overlay_v1 into a copy of base_bundle.

    Does not mutate base_bundle or touch artifacts/rules/.
    Uses logical filename 'rule_overlay.json' in RuleManifest.rule_files so no
    host temporary directory path is ever leaked.
    """
    merged_rules: list[dict[str, Any]] = copy.deepcopy(base_bundle.merged_rules)
    overlay_checkers = sorted(
        dict.fromkeys(cid.strip() for cid in overlay.checker_ids if cid.strip())
    )
    overlay_checker_set = set(overlay_checkers)

    target_buckets: list[dict[str, Any]] = [
        bucket
        for bucket in merged_rules
        if set(bucket.get("checkerIds", ())) == overlay_checker_set
    ]
    if not target_buckets:
        target_buckets = [
            bucket
            for bucket in merged_rules
            if set(bucket.get("checkerIds", ())) & overlay_checker_set
        ]
    if not target_buckets:
        new_bucket: dict[str, Any] = {
            "checkerIds": list(overlay_checkers),
            "entrypoints": [],
            "sources": {},
            "sinks": {},
            "sanitizers": {},
        }
        merged_rules.append(new_bucket)
        target_buckets = [new_bucket]

    skipped_entrypoints: list[str] = []

    for bucket in target_buckets:
        sources_sec = bucket.setdefault("sources", {})
        for src in overlay.sources:
            group = sources_sec.setdefault(src.yasa_kind, [])
            group.append(
                {
                    "path": src.path,
                    "scopeFile": _normalize_scope_file(src.scope_file),
                    "scopeFunc": _normalize_scope_func(src.scope_func),
                }
            )

        sinks_sec = bucket.setdefault("sinks", {})
        for sink in overlay.sinks:
            group = sinks_sec.setdefault(sink.yasa_kind, [])
            group.append(
                {
                    "fsig": sink.fsig,
                    "args": list(sink.args),
                    "attribute": sink.cwe_tag,
                }
            )

        san_sec = bucket.setdefault("sanitizers", {})
        for san in overlay.sanitizers:
            group = san_sec.setdefault(san.yasa_kind, [])
            group.append({"fsig": san.fsig})

    # Keep custom entrypoints opt-in by default; when enabled, emit YASA's verified schema
    # ({attribute, filePath (source-root-relative '/...'), functionName}).
    for ep in overlay.entrypoints:
        if include_entrypoints:
            for bucket in target_buckets:
                ep_sec = bucket.setdefault("entrypoints", [])
                ep_sec.append(
                    {
                        "attribute": ep.kind,
                        "filePath": _normalize_scope_file(ep.file_path),
                        "functionName": ep.func_name,
                    }
                )
        else:
            skipped_entrypoints.append(f"{ep.kind}:{ep.file_path}:{ep.func_name}")

    # Canonical deduplication & sorting across every bucket
    for bucket in merged_rules:
        if "entrypoints" in bucket and isinstance(bucket["entrypoints"], list):
            bucket["entrypoints"] = _dedup_and_sort(bucket["entrypoints"])
        for sec_name in ("sources", "sinks", "sanitizers"):
            sec = bucket.get(sec_name)
            if not isinstance(sec, dict):
                continue
            bucket[sec_name] = {
                k: _dedup_and_sort(sec[k]) for k in sorted(sec) if isinstance(sec[k], list)
            }

    merged_rules.sort(key=lambda b: tuple(b.get("checkerIds", ())))
    effective_hash = json_sha256(merged_rules)
    overlay_hash = compute_rule_overlay_hash(overlay)

    logical_files = list(base_bundle.manifest.rule_files)
    if RULE_OVERLAY_FILENAME not in logical_files:
        logical_files.append(RULE_OVERLAY_FILENAME)

    manifest = RuleManifest(
        rule_files=logical_files,
        rule_bundle_hash=effective_hash,
    )
    bundle = RuleBundle(manifest=manifest, merged_rules=merged_rules)
    return OverlayMergeResult(
        bundle=bundle,
        overlay_hash=overlay_hash,
        effective_rule_bundle_hash=effective_hash,
        skipped_entrypoints=tuple(sorted(skipped_entrypoints)),
    )
