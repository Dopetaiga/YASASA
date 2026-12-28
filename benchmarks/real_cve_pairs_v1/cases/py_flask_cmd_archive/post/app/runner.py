import subprocess
from app.validators import resolve_archive_target

def run_tar_command(archive_name: str) -> int:
    target = resolve_archive_target(archive_name)
    completed = subprocess.run(["tar", "-czf", target, "/srv/data"], shell=False, check=False)
    return completed.returncode
