from app.http_client import fetch_endpoint

def dispatch_webhook(channel: str) -> bytes:
    return fetch_endpoint(channel)
