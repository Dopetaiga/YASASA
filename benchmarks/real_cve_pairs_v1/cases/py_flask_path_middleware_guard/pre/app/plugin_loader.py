from app.config import PLUGIN_DIR

def read_manifest(plugin_name: str) -> str:
    manifest_path = PLUGIN_DIR + "/" + plugin_name + ".json"
    with open(manifest_path, "r", encoding="utf-8") as fh:
        return fh.read()
