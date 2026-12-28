from custom_runtime import shell_exec_tool

def dispatch_job(arg: str):
    JOBS = {"sync": "worker --sync"}
    safe_cmd = JOBS.get(arg, "worker --sync")
    return shell_exec_tool(safe_cmd)
