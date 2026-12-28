from fastapi import FastAPI
from app.helper import run_ping

app = FastAPI()

@app.get("/ping")
def ping(host: str):
    return run_ping(host)
