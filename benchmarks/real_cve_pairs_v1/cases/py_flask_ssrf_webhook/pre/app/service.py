from app.http_client import fetch_endpoint

def dispatch_webhook(callback_url: str) -> bytes:
    return fetch_endpoint(callback_url)
