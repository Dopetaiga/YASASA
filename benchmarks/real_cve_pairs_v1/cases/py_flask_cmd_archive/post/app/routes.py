from fastapi import FastAPI
from app.service import create_archive

app = FastAPI()

@app.get("/api/archive")
def trigger_archive(name: str):
    return {"rc": create_archive(name)}
