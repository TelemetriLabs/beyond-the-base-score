#!/usr/bin/env python3
"""Reproduce the descriptive CVSS 3.1 analysis from the included CSAF snapshots."""
import collections
import csv
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent
base = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"
sample = (root / "sample.txt").read_text().splitlines()
assert len(sample) == len(set(sample)) == 50
rows, manifest = [], []
for path in sample:
    file = root / "raw" / Path(path).name
    raw = file.read_bytes()
    advisory = json.loads(raw)
    tracking = advisory["document"]["tracking"]
    title = advisory["document"]["title"]
    manifest.append(dict(advisory_id=tracking["id"], title=title,
                         initial_release=tracking["initial_release_date"],
                         current_release=tracking["current_release_date"],
                         sha256=hashlib.sha256(raw).hexdigest(), source=base+path))
    for v in advisory["vulnerabilities"]:
        for s in v.get("scores", []):
            a = s["cvss_v3"]
            assert a["version"] == "3.1"
            metrics = dict(x.split(":",1) for x in a["vectorString"].split("/")[1:])
            rows.append(dict(advisory_id=tracking["id"], title=title, cve=v["cve"],
                             version=a["version"], base_score=a["baseScore"],
                             vector=a["vectorString"], product_ids=";".join(s["products"]),
                             **{k: metrics[k] for k in ("AV","AC","PR","UI","S","C","I","A")},
                             source=base+path))
def write_csv(name, records):
    with (root/name).open("w", newline="", encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]))
        w.writeheader()
        w.writerows(records)
def severity(n):
    return "Critical" if n>=9 else "High" if n>=7 else "Medium" if n>=4 else "Low" if n>0 else "None"
# Highest observed item per CVE, deterministic tie handling. The original
# product-specific score records remain in scores.csv.
by_cve={}
for r in sorted(rows,key=lambda r:(r["base_score"],r["advisory_id"],r["vector"],r["product_ids"])):
    by_cve[r["cve"]]=r
unique=[dict(r,severity=severity(r["base_score"])) for _,r in sorted(by_cve.items())]
medium=[r for r in unique if r["severity"]=="Medium"]
matched=[r for r in unique if r["base_score"]==7.5 and
         tuple(r[k] for k in ("AV","AC","PR","UI","S"))==("N","L","N","N","U")
         and sorted(r[k] for k in ("C","I","A"))==["H","N","N"]]
conflicts={c: sorted({(r["base_score"],r["vector"]) for r in rows if r["cve"]==c})
           for c in by_cve}
summary=dict(advisories=len(manifest),score_records=len(rows),
             advisory_cve_pairs=len({(r["advisory_id"],r["cve"]) for r in rows}),
             unique_cves=len(unique),severity=dict(collections.Counter(r["severity"] for r in unique)),
             medium_high_availability=sum(r["A"]=="H" for r in medium),
             medium_high_integrity=sum(r["I"]=="H" for r in medium),
             medium_both=sum(r["A"]==r["I"]=="H" for r in medium),
             medium_either=sum(r["A"]=="H" or r["I"]=="H" for r in medium),
             matched_7_5=len(matched),
             matched_7_5_impact={k:sum(r[k]=="H" for r in matched) for k in ("C","I","A")},
             siemens_titled_advisories=sum(r["title"].startswith("Siemens ") for r in manifest),
             conflicting_cve_scores={c:s for c,s in conflicts.items() if len(s)>1})
write_csv("advisories.csv",manifest)
write_csv("scores.csv",rows)
write_csv("unique_cves_max_score.csv",unique)
write_csv("matched_7_5.csv",matched)
(root/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
print(json.dumps(summary,indent=2))
