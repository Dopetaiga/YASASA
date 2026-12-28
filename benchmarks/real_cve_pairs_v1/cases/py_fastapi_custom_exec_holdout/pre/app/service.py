from app import exec_engine

def sync_mirror(ctx: dict, repo_ref: str) -> int:
    cmd = "git fetch origin " + repo_ref
    return exec_engine.run_job(ctx, cmd)
