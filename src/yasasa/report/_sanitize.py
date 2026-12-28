"""Redact report data without modifying schema keys or literal enum values."""

from collections.abc import Collection, Sequence
from typing import Literal, get_origin

from pydantic import BaseModel

from ..models import AnyAuditReport
from ..security import HEADER_FIELD_PATTERN, REDACTED_TOKEN, Redactor


def _unique(label: str, used: Collection[str]) -> str:
    """Keep different paths and finding IDs distinct even if redaction collapses them."""
    candidate = label
    suffix = 2
    while candidate in used:
        candidate = f"{label} ({suffix})"
        suffix += 1
    return candidate


def sanitize_report[T: AnyAuditReport](report: T, *, extra_secrets: Sequence[str] = ()) -> T:
    """Return an independent report containing only exportable, redacted fields."""
    unified = Redactor((), extra_secrets=extra_secrets)
    ids: dict[str, str] = {}
    used_ids: set[str] = set()

    def redact(text: str) -> str:
        return unified.text(text)

    def clean(value: object) -> object:
        if isinstance(value, BaseModel):
            for name, field in type(value).model_fields.items():
                if name == "finding_id":
                    original = value.finding_id
                    if original not in ids:
                        ids[original] = _unique(redact(original), used_ids)
                        used_ids.add(ids[original])
                    value.finding_id = ids[original]
                elif get_origin(field.annotation) is not Literal:
                    setattr(value, name, clean(getattr(value, name)))
        elif isinstance(value, str):
            return redact(value)
        elif isinstance(value, list):
            return [clean(item) for item in value]
        elif isinstance(value, dict):
            result = {}
            for key, item in value.items():
                unique = _unique(redact(key), result)
                if HEADER_FIELD_PATTERN.fullmatch(key.strip()) and isinstance(item, str):
                    item = REDACTED_TOKEN
                result[unique] = clean(item)
            return result
        return value

    # Dump through the concrete report class so ContextSlice subclasses lose their full source.
    exported = type(report).model_validate(report.model_dump())
    clean(exported)
    return exported
