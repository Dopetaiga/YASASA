import urllib.request

def proxy_get(endpoint: str):
    ENDPOINTS = {"health": "https://example.com/health"}
    url = ENDPOINTS.get(endpoint, "https://example.com/health")
    return urllib.request.urlopen(url).read()
