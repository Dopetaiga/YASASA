from app.plugin_loader import read_manifest

def load_plugin_manifest(plugin_name: str) -> str:
    return read_manifest(plugin_name)
