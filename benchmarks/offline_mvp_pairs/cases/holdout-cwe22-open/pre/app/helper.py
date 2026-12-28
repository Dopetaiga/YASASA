def read_report(doc_name: str):
    full = "/srv/reports/" + doc_name
    return open(full).read()
