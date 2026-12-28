from fastapi import FastAPI
from app.service import dispatch_webhook

app = FastAPI()

@app.post("/api/webhook")
def send_webhook(callback_url: str):
    return {"size": len(dispatch_webhook(callback_url))}
