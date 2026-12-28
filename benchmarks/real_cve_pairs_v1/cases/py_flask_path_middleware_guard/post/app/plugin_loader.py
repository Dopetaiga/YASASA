def read_manifest(resolved_manifest_path: str) -> str:
    with open(resolved_manifest_path, "r", encoding="utf-8") as fh:
        return fh.read()
