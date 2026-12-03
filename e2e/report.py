#!/usr/bin/env python3
"""Prints a markdown comparison of results-<label>.json files.

    e2e/report.py /tmp/e2e-out/results-v120.json /tmp/e2e-out/results-main.json
"""
import json
import sys


def cell(c):
    if c is None:
        return "-"
    got = c["got"].replace("|", "/").replace("\n", " ")
    if len(got) > 70:
        got = got[:67] + "..."
    return f"{c['status'].upper()}: {got}"


reports = [json.load(open(p)) for p in sys.argv[1:]]
order, names = [], {}
for r in reports:
    for c in r["checks"]:
        if c["id"] not in names:
            order.append(c["id"])
        if c["status"] != "n/a" or c["id"] not in names:
            names[c["id"]] = (c["area"], c["name"], c["expect"])

labels = [r["label"] for r in reports]
print("| ID | Area | Check | Expected (v1.2.1) | " + " | ".join(labels) + " |")
print("| --- | --- | --- | --- | " + " | ".join("---" for _ in labels) + " |")
for cid in order:
    area, name, expect = names[cid]
    cells = []
    for r in reports:
        found = next((c for c in r["checks"] if c["id"] == cid), None)
        cells.append(cell(found))
    print(f"| {cid} | {area} | {name} | {expect} | " + " | ".join(cells) + " |")

print()
print("| Path | Kind | " + " | ".join(f"{l} p50 / p99 (ms)" for l in labels) + " |")
print("| --- | --- | " + " | ".join("---" for _ in labels) + " |")
keys = []
for r in reports:
    for l in r["latency"]:
        k = (l["path"], l["kind"])
        if k not in keys:
            keys.append(k)
for k in keys:
    cells = []
    for r in reports:
        l = next((x for x in r["latency"] if (x["path"], x["kind"]) == k), None)
        cells.append("-" if l is None else f"{l['p50_us']/1000:.2f} / {l['p99_us']/1000:.2f} (n={l['n']}, err={l['errors']})")
    print(f"| {k[0]} | {k[1]} | " + " | ".join(cells) + " |")

if len(reports) >= 2:
    a, b = set(reports[0]["metric_names"] or []), set(reports[-1]["metric_names"] or [])
    print()
    print(f"Metrics only in {labels[0]}: {sorted(a - b)}")
    print(f"Metrics only in {labels[-1]}: {sorted(b - a)}")
    ha, hb = set((reports[0]["health_body"] or {}).keys()), set((reports[-1]["health_body"] or {}).keys())
    print(f"/health keys only in {labels[0]}: {sorted(ha - hb)}; only in {labels[-1]}: {sorted(hb - ha)}")
