def run_job(ctx: dict, command_str: str) -> int:
    # Opaque native/external runner wrapper; dangerous shell command is at args[1].
    return len(str(ctx)) + len(command_str)
