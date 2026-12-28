from custom_runtime import shell_exec_tool

def run_custom(cmd: str):
    full_cmd = "tool " + cmd
    return shell_exec_tool(full_cmd)
