import urllib.request

def fetch_url(url: str):
    ALLOWED = {"status": "https://example.com/status"}
    target = ALLOWED.get(url, "https://example.com/status")
    return urllib.request.urlopen(target).read()
