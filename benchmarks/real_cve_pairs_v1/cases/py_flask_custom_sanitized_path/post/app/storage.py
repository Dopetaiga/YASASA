from app.sec_guard import safe_relpath

def load_template(template_name: str) -> str:
    safe_path = safe_relpath(template_name)
    with open(safe_path, "r", encoding="utf-8") as fh:
        return fh.read()
