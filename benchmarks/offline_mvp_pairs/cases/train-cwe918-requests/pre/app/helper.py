import urllib.request

def proxy_get(endpoint: str):
    url = endpoint
    return urllib.request.urlopen(url).read()
