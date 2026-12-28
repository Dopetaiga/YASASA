from app.runner import run_tar_command

def create_archive(archive_name: str) -> int:
    return run_tar_command(archive_name)
