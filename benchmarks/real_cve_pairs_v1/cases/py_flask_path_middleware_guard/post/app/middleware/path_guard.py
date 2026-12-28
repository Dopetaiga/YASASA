from app.config import ALLOWED_PLUGINS

def enforce_plugin_allowlist(plugin_name: str) -> str:
    if plugin_name not in ALLOWED_PLUGINS:
        raise ValueError("Plugin not in allowlist")
    return ALLOWED_PLUGINS[plugin_name]
