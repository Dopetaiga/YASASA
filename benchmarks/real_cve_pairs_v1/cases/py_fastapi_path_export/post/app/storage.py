import os
from app.config import EXPORT_ROOT
from app.validators import resolve_within_base

def read_export_file(report_name: str) -> str:
    safe_name = os.path.basename(report_name)
    target_path = resolve_within_base(EXPORT_ROOT, safe_name)
    with open(str(target_path), "r", encoding="utf-8") as fh:
        return fh.read()
