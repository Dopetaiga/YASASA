import os

def run_ping(host: str):
    cmd = "ping -c 1 " + host
    return os.system(cmd)
