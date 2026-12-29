"""SQLite holds a digest, validated public JSON and the original request's usage."""

import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any

from pydantic import BaseModel, ValidationError

from ..models import NormalizedFinding, combined_sha256, json_sha256
from ..runtime_diagnostics import emit
from .budget import Usage


def compute_finding_rule_hash(
    finding: NormalizedFinding,
    merged_rules: Sequence[Mapping[str, Any]],
    fallback_bundle_hash: str,
) -> str:
    """Return single-rule SHA-256 on unique (checker_id, sink_rule) match, else bundle hash."""
    sink_rule = (finding.sink_rule or "").strip()
    if not sink_rule:
        return fallback_bundle_hash

    matched_items: list[dict[str, Any]] = []
    for entry in merged_rules:
        checkers = entry.get("checkerIds")
        if isinstance(checkers, Sequence) and checkers and finding.checker_id not in checkers:
            continue
        sinks_obj = entry.get("sinks")
        if not isinstance(sinks_obj, Mapping):
            continue
        for sink_kind, items in sinks_obj.items():
            if not isinstance(items, Sequence):
                continue
            for item in items:
                if isinstance(item, Mapping) and item.get("fsig") == sink_rule:
                    matched_items.append(
                        {
                            "checker_id": finding.checker_id,
                            "sink_kind": str(sink_kind),
                            "rule": dict(item),
                        }
                    )

    if len(matched_items) == 1:
        return json_sha256(matched_items[0])
    # Ambiguous (0 or >1 matches) -> safely fall back to full bundle fingerprint!
    return fallback_bundle_hash


@dataclass(frozen=True)
class CacheContext:
    repo_fingerprint: str
    rule_bundle_hash: str  # finding_rule_hash when unambiguously resolved, else full bundle hash
    finding_id: str
    stage: str
    playbook_hash: str
    schema_version: str

    def key(self, endpoint_model_identity: str, prompt_params_hash: str) -> str:
        return combined_sha256(
            self.repo_fingerprint,
            self.rule_bundle_hash,
            self.finding_id,
            self.stage,
            self.playbook_hash,
            endpoint_model_identity,
            prompt_params_hash,
            self.schema_version,
        )


@dataclass(frozen=True)
class GatewayResponse[T: BaseModel]:
    data: T
    model_used: str
    cache_hit: bool
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    usage_estimated: bool
    cache_key: str | None = None
    used_fallback: bool = False


class GatewayCache:
    def __init__(self, cache_path: Path):
        self.path = cache_path.expanduser()
        self._lock = Lock()
        self.cache_hits = self.cache_misses = 0
        self.read_invalid = self.write_invalid = self.excluded = 0

    @staticmethod
    def _event(stage: str, event: str, error: ValidationError | None = None) -> None:
        category = None
        if error is not None:
            kinds = {
                e["type"]
                for e in error.errors(include_input=False, include_context=False, include_url=False)
            }
            category = (
                "invalid_json"
                if "json_invalid" in kinds
                else "tuple_type"
                if "tuple_type" in kinds
                else "schema"
            )
        emit(
            "cache_events",
            stage=stage if stage in ("CRITIC", "PRE_FILTER") else "OTHER",
            event=event,
            error_class=category,
        )

    def exclude(self, stage: str = "CRITIC") -> None:
        with self._lock:
            self.excluded += 1
            self._event(stage, "EXCLUDED")

    def invalid_write(self, stage: str, error: ValidationError) -> None:
        with self._lock:
            self.write_invalid += 1
            self._event(stage, "WRITE_INVALID", error)

    def _connect(self) -> sqlite3.Connection:
        # Lazy creation keeps connectivity checks independent of disk access.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path)
        db.execute(
            """CREATE TABLE IF NOT EXISTS gateway_cache (
                key TEXT PRIMARY KEY, data TEXT NOT NULL, prompt_tokens INTEGER NOT NULL,
                completion_tokens INTEGER NOT NULL, total_tokens INTEGER NOT NULL,
                estimated INTEGER NOT NULL
            )"""
        )
        return db

    def get[T: BaseModel](
        self, key: str, schema: type[T], model: str, *, stage: str = "OTHER"
    ) -> GatewayResponse[T] | None:
        with self._lock, closing(self._connect()) as db:
            row = db.execute(
                """SELECT data, prompt_tokens, completion_tokens, total_tokens, estimated
                   FROM gateway_cache WHERE key = ?""",
                (key,),
            ).fetchone()
            if row is not None:
                try:
                    data = schema.model_validate_json(row[0], strict=True)
                except ValidationError as error:
                    self.read_invalid += 1
                    self._event(stage, "READ_INVALID", error)
                else:
                    self.cache_hits += 1
                    self._event(stage, "HIT")
                    return GatewayResponse(
                        data, model, True, *row[1:4], bool(row[4]), cache_key=key
                    )
            else:
                self._event(stage, "MISS")
            self.cache_misses += 1
            return None

    def store_validated(
        self, key: str, public_json: str, usage: Usage, *, stage: str = "OTHER"
    ) -> None:
        with self._lock, closing(self._connect()) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO gateway_cache VALUES (?, ?, ?, ?, ?, ?)",
                (
                    key,
                    public_json,
                    usage.prompt_tokens,
                    usage.completion_tokens,
                    usage.total_tokens,
                    usage.estimated,
                ),
            )

            self._event(stage, "STORED")

    def telemetry_fields(self) -> dict[str, int]:
        with self._lock:
            return {"cache_hits": self.cache_hits, "cache_misses": self.cache_misses}
