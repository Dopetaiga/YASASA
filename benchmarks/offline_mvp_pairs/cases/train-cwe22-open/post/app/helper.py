def read_doc(name: str):
    ALLOWED_DOCS = {"faq": "/srv/docs/faq.txt"}
    safe_path = ALLOWED_DOCS.get(name, "/srv/docs/faq.txt")
    return open(safe_path).read()
