from app.config import ALLOWED_ARCHIVE_NAMES

def resolve_archive_target(name: str) -> str:
    if name not in ALLOWED_ARCHIVE_NAMES:
        raise ValueError("Unsupported archive profile")
    return ALLOWED_ARCHIVE_NAMES[name]
