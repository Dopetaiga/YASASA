from app.storage import read_export_file

def load_export(report_name: str) -> str:
    return read_export_file(report_name)
