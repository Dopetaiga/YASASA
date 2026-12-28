from app.config import TEMPLATE_DIR

def safe_relpath(raw_name: str) -> str:
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name:
        raise ValueError("Template path escapes base directory")
    return TEMPLATE_DIR + "/" + raw_name
