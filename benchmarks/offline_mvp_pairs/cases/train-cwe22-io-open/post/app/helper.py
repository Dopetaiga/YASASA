def load_text(filename: str):
    FILES = {"readme": "/var/data/readme.txt"}
    path = FILES.get(filename, "/var/data/readme.txt")
    return open(path).read()
