from fastapi import FastAPI
from app.helper import dispatch_job

app = FastAPI()

@app.get("/job")
def job(arg: str):
    return dispatch_job(arg)
