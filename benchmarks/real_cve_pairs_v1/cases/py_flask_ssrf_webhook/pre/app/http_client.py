import urllib.request

def fetch_endpoint(callback_url: str) -> bytes:
    with urllib.request.urlopen(callback_url) as resp:
        return resp.read()
