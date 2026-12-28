from fastapi import FastAPI
from app.service import load_export

app = FastAPI()

@app.get("/api/exports")
def get_export(report_name: str):
    return {"content": load_export(report_name)}
