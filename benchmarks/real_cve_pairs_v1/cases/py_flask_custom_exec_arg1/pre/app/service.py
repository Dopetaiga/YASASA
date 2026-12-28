from app import exec_engine

def dispatch_build(ctx: dict, target_branch: str) -> int:
    cmd = "git checkout " + target_branch
    return exec_engine.run_job(ctx, cmd)
