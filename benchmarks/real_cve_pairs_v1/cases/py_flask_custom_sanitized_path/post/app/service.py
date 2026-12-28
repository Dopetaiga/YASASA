from app.storage import load_template

def render_template_source(template_name: str) -> str:
    return load_template(template_name)
