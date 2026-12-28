from fastapi import FastAPI
from app.helper import load_text

app = FastAPI()

@app.get("/text")
def text(filename: str):
    return load_text(filename)
