import urllib.request

def fetch_url(url: str):
    target = url
    return urllib.request.urlopen(target).read()
