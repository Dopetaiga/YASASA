from fastapi import FastAPI
from app.helper import fetch_url

app = FastAPI()

@app.get("/fetch")
def fetch(url: str):
    return fetch_url(url)
