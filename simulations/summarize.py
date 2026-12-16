"""Prints the reconstruction summary for the demo script. Usage: summarize.py <api> <case_id>"""
import json
import sys
import urllib.request

api, case = sys.argv[1], sys.argv[2]


def call(path, method="GET"):
    req = urllib.request.Request(api + path, method=method, data=b"" if method == "POST" else None)
    return json.load(urllib.request.urlopen(req))


v = call(f"/api/cases/{case}/verify", "POST")
print("Integrity:", v["result"], v["counts"], "| chain ok:", v["chain_ok"])
r = call(f"/api/cases/{case}/reconstruct", "POST")
print("Container deleted:", r["container_deleted"], "| data source:", r["data_source"])
print("Evidence records:", r["stats"]["evidence_total"], r["stats"]["by_type"])
for f in r["findings"]:
    print("  [%-6s] [%-8s] %s" % (f["severity"], f["kind"], f["title"]))
for m in r["missing_evidence"]:
    print("  gap:", m["artifact_type"], "-", m["description"])
