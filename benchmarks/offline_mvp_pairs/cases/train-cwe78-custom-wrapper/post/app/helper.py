from custom_runtime import shell_exec_tool

def run_custom(cmd: str):
    COMMANDS = {"health": "tool --health"}
    safe = COMMANDS.get(cmd, "tool --health")
    return shell_exec_tool(safe)
