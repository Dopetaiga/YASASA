from app.config import ALLOWED_WEBHOOKS

def select_webhook_url(channel: str) -> str:
    if channel not in ALLOWED_WEBHOOKS:
        raise ValueError("Unknown webhook channel")
    return ALLOWED_WEBHOOKS[channel]
