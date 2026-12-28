import urllib.request
from app.validators import select_webhook_url

def fetch_endpoint(channel: str) -> bytes:
    target_url = select_webhook_url(channel)
    with urllib.request.urlopen(target_url) as resp:
        return resp.read()
