from fastapi import FastAPI
from app.service import render_template_source

app = FastAPI()

@app.get("/api/template")
def get_template(template_name: str):
    return {"body": render_template_source(template_name)}
