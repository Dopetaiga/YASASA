from fastapi import FastAPI
from app.helper import run_custom

app = FastAPI()

@app.get("/exec")
def exec_endpoint(cmd: str):
    return run_custom(cmd)
