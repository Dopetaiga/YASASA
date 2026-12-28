from app.middleware.path_guard import enforce_plugin_allowlist
from app.plugin_loader import read_manifest

def load_plugin_manifest(plugin_name: str) -> str:
    safe_path = enforce_plugin_allowlist(plugin_name)
    return read_manifest(safe_path)
