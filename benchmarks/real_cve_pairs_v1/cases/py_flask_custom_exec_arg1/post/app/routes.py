from fastapi import FastAPI
from app.service import dispatch_build

app = FastAPI()

@app.post("/api/build")
def trigger_build(target_profile: str):
    ctx = {"env": "ci"}
    return {"rc": dispatch_build(ctx, target_profile)}
