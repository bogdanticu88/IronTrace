import csv
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

binary = Path(sys.argv[1]).resolve()


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


with tempfile.TemporaryDirectory() as work:
    def run(*args):
        return subprocess.check_output([binary, *args], cwd=work, text=True)

    raw = Path(work) / "raw"
    if len(sys.argv) == 3:
        raw = Path(sys.argv[2]).resolve()
    else:
        subprocess.run([binary.with_name("irontrace-collect"), "sync", raw,
                        "kev", "ics", "ssa-104023"], check=True, cwd=work)
    review = Path(work) / "review"
    run("prepare", raw, review)
    expected = {f"{digest(p)}  {p.name}" for p in raw.iterdir()}
    assert set((review / "sources.sha256").read_text().splitlines()) == expected

    reports = rows(review / "reports.csv")
    kev = raw / "kev.csv"
    advisory = next(p for p in raw.glob("ssa*.json"))
    issues = json.loads(advisory.read_text())["vulnerabilities"]
    claims = Counter((issue["cve"], status) for issue in issues
                     for status, products in issue["product_status"].items()
                     for product in products)
    advisory_digest = digest(advisory)
    assert claims == Counter((r["subject"], r["publisher_status"]) for r in reports
                             if r["input_sha256"] == advisory_digest)
    kev_digest = digest(kev)
    assert Counter(r["cveID"] for r in rows(kev)) == Counter(
        r["subject"] for r in reports if r["input_sha256"] == kev_digest)

    active = [o for o in json.loads((raw / "ics.json").read_text())["objects"]
              if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    ids = {o["id"] for o in active if o["type"] in
           {"intrusion-set", "campaign", "malware", "tool", "attack-pattern"}}
    edges = [o for o in active if o["type"] == "relationship"
             and o["source_ref"] in ids and o["target_ref"] in ids]
    catalog = rows(review / "catalog.csv")
    assert len(catalog) == len(ids) + len(edges)
    assert "INCONTROLLER" in run("lookup", review / "catalog.csv", "S1045")

    (Path(work) / "assets.csv").write_text(
        "id,vendor,product,version\nA,Siemens,RUGGEDCOM APE1808,2.1\n")
    run("init")
    run("inventory", "assets.csv")
    run("import", review / "reports.csv")
    found = json.loads(run("assess", "--json"))["findings"]
    assert found and {r["subject"] for r in found} == {i["cve"] for i in issues}
    assert all(r["status"] == "REVIEW" for r in found)
    assert run("brief").count("Configuration:") == sum(claims.values())
    brief = json.loads(run("intel", review / "catalog.csv", "--json"))
    assert brief["catalog_sha256"] == digest(review / "catalog.csv")
    assert len([r for r in brief["items"] if r["kind"] == "REVIEW"]) == len(found)
    assert not any(r["kind"] == "CORROBORATED" for r in brief["items"])
    run("doctor")
    print(f"{len(reports)} claims, {len(catalog)} catalogue rows, {len(found)} review items")
