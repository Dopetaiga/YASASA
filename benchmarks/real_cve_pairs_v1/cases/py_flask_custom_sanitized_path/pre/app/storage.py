from app.config import TEMPLATE_DIR

def load_template(template_name: str) -> str:
    full_path = TEMPLATE_DIR + "/" + template_name
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()
