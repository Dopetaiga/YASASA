from app import exec_engine
from app.config import ALLOWED_MIRRORS

def sync_mirror(ctx: dict, mirror_key: str) -> int:
    if mirror_key not in ALLOWED_MIRRORS:
        raise ValueError("Unknown mirror key")
    fixed_cmd = ALLOWED_MIRRORS[mirror_key]
    return exec_engine.run_job(ctx, fixed_cmd)
