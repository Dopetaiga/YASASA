from app import exec_engine
from app.config import PRESET_BUILD_COMMANDS

def dispatch_build(ctx: dict, target_profile: str) -> int:
    if target_profile not in PRESET_BUILD_COMMANDS:
        raise ValueError("Unsupported build profile")
    fixed_cmd = PRESET_BUILD_COMMANDS[target_profile]
    return exec_engine.run_job(ctx, fixed_cmd)
