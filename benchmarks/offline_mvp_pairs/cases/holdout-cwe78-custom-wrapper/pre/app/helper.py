from custom_runtime import shell_exec_tool

def dispatch_job(arg: str):
    cmd = "worker " + arg
    return shell_exec_tool(cmd)
