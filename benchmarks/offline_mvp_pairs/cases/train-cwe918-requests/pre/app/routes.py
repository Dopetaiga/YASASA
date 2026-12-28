from fastapi import FastAPI
from app.helper import proxy_get

app = FastAPI()

@app.get("/proxy")
def proxy(endpoint: str):
    return proxy_get(endpoint)
