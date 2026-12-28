from pathlib import Path

def resolve_within_base(base: Path, filename: str) -> Path:
    resolved = (base / filename).resolve()
    if not resolved.is_relative_to(base.resolve()):
        raise ValueError("Path escapes export root")
    return resolved
