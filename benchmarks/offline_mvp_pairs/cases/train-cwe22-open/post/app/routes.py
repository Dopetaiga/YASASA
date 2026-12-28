from fastapi import FastAPI
from app.helper import read_doc

app = FastAPI()

@app.get("/doc")
def doc(name: str):
    return read_doc(name)
