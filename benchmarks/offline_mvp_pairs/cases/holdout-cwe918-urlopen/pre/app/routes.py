from fastapi import FastAPI
from app.helper import fetch_remote

app = FastAPI()

@app.get("/remote")
def remote(target: str):
    return fetch_remote(target)
