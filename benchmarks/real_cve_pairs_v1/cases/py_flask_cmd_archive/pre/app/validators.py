from app.config import ALLOWED_ARCHIVE_NAMES

def ensure_safe_archive_name(name: str) -> str:
    if name not in ALLOWED_ARCHIVE_NAMES:
        raise ValueError("Unsupported archive profile")
    return name
