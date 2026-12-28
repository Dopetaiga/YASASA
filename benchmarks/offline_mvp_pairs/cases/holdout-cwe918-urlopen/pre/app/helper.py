import urllib.request

def fetch_remote(target: str):
    url = target
    return urllib.request.urlopen(url).read()
