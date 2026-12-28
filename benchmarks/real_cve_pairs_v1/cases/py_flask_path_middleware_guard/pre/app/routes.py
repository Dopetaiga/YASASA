from fastapi import FastAPI
from app.service import load_plugin_manifest

app = FastAPI()

@app.get("/api/plugins")
def plugin_info(plugin_name: str):
    return {"manifest": load_plugin_manifest(plugin_name)}
