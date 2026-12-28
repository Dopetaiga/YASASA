import subprocess

def run_tar_command(archive_name: str) -> int:
    cmd = "tar -czf /var/backups/" + archive_name + ".tar.gz /srv/data"
    completed = subprocess.run(cmd, shell=True, check=False)
    return completed.returncode
