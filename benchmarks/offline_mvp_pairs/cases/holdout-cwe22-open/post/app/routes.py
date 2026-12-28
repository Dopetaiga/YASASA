from fastapi import FastAPI
from app.helper import read_report

app = FastAPI()

@app.get("/report")
def report(doc_name: str):
    return read_report(doc_name)
