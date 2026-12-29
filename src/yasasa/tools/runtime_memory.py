"""Optional bounded, per-physical-snapshot memory for deterministic line reads."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

type Domain = tuple[str, str, int]
type Scope = tuple[str, str, str, str, Domain]
type Counter = Callable[[str, int], None]
type Key = tuple[object, ...]


@dataclass(frozen=True, slots=True)
class RuntimeOptions:
    layout: Literal["legacy", "stable"] = "legacy"
    reuse: bool = False
    notes: bool = False


DEFAULT_OPTIONS = RuntimeOptions()


class SnapshotMemory:
    def __init__(
        self,
        run_id: str,
        snapshot_id: str,
        fingerprint: str,
        language: str,
        options: RuntimeOptions,
    ):
        self.snapshot = (run_id, snapshot_id, fingerprint, language)
        self.options = options
        self.entries: OrderedDict[Key, bytes] = OrderedDict()
        self.size = 0
        self.notes: dict[tuple[Scope, int, int, int, int], None] = {}

    def scope(self, domain: Domain | None) -> Scope | None:
        return (*self.snapshot, domain) if domain else None

    def get(self, key: Key) -> bytes | None:
        if key in self.entries:
            self.entries.move_to_end(key)
            return self.entries[key]
        return None

    def put(self, key: Key, data: bytes) -> None:
        if len(data) > 2 * 1024 * 1024:
            return
        self.size -= len(self.entries.pop(key, b""))
        self.entries[key] = data
        self.size += len(data)
        while len(self.entries) > 64 or self.size > 2 * 1024 * 1024:
            self.size -= len(self.entries.popitem(last=False)[1])

    def remember(
        self, domain: Domain | None, index: int, span: tuple[int, int], items: int
    ) -> None:
        scope = self.scope(domain)
        if scope and self.options.notes:
            self.notes.setdefault((scope, index, *span, items), None)
            if len(self.notes) > 32:
                self.notes.pop(next(iter(self.notes)))

    def render(
        self, domain: Domain | None, files: tuple[str, ...], authorized: frozenset[str]
    ) -> str:
        scope = self.scope(domain)
        if not scope or not self.options.notes:
            return ""
        visible = {path: i for i, path in enumerate(sorted(authorized), 1)}
        text = ""
        for key, index, start, end, items in self.notes:
            if key != scope or not 0 <= index < len(files) or files[index] not in visible:
                continue
            entry = f"read_file_lines #{visible[files[index]]} {start}-{end} ({items})\n"
            if len(text) + len(entry) > 512:
                break
            text += entry
        return text

    def clear(self) -> None:
        self.entries.clear()
        self.notes.clear()
        self.size = 0


@dataclass(slots=True)
class ReadProbe:
    """A single dispatch. Admit the full read only after a successful complete observation."""

    memory: SnapshotMemory
    policy: Key
    span: tuple[int, int]
    key: Key | None = None
    data: bytes | None = None
    observation: bytes | None = None

    def commit(self, observation: str) -> None:
        if self.key is not None and self.data is not None:
            self.memory.put(self.key, self.data)
            self.memory.put((self.key, "read_file_lines", self.span), observation.encode())
