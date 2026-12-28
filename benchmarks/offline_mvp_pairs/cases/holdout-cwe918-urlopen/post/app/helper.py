import urllib.request

def fetch_remote(target: str):
    URLS = {"docs": "https://example.com/docs"}
    safe = URLS.get(target, "https://example.com/docs")
    return urllib.request.urlopen(safe).read()
