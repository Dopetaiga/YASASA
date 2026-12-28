def load_text(filename: str):
    path = "/var/data/" + filename
    return open(path).read()
