import os

def run_task(cmd: str):
    try:
        return os.system(cmd)
    except ValueError, KeyError:
        return -1
