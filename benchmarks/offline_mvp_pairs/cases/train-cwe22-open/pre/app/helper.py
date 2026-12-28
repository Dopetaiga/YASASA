def read_doc(name: str):
    path = "/srv/docs/" + name
    return open(path).read()
