from app.config import EXPORT_ROOT

def read_export_file(report_name: str) -> str:
    target_path = str(EXPORT_ROOT) + "/" + report_name
    with open(target_path, "r", encoding="utf-8") as fh:
        return fh.read()
