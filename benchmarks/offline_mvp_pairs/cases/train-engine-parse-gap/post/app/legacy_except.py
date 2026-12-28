def run_task(cmd: str):
    try:
        return 0
    except (ValueError, KeyError):
        return -1
