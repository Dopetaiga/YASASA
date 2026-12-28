def read_report(doc_name: str):
    REPORTS = {"daily": "/srv/reports/daily.txt"}
    safe = REPORTS.get(doc_name, "/srv/reports/daily.txt")
    return open(safe).read()
