from fastapi import FastAPI
from app.service import sync_mirror

app = FastAPI()

@app.post("/api/mirror/sync")
def trigger_sync(mirror_key: str):
    ctx = {"actor": "scheduler"}
    return {"rc": sync_mirror(ctx, mirror_key)}
