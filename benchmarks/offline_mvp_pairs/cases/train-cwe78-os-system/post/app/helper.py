import os

def run_ping(host: str):
    ALLOWED_HOSTS = {"127.0.0.1": "127.0.0.1", "localhost": "localhost"}
    target = ALLOWED_HOSTS.get(host, "127.0.0.1")
    return os.system("ping -c 1 " + target)
