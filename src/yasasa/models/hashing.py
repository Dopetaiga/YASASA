"""Stable identifiers for serialized records."""

import hashlib
import json


def json_sha256(value: object) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def combined_sha256(*parts: object) -> str:
    return json_sha256(parts)


def compute_finding_id(
    entrypoint_file: str, entrypoint_func: str, sink_file: str, sink_line: int, rule_name: str
) -> str:
    if sink_line < 1:
        raise ValueError("sink_line must be positive")
    return combined_sha256(entrypoint_file, entrypoint_func, sink_file, sink_line, rule_name)[:16]
