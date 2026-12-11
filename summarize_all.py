import json
import glob
import os
import csv

rows = []
for path in sorted(glob.glob("output/*_correlated.json")):
    name = os.path.basename(path).replace("_correlated.json", "")
    with open(path) as f:
        d = json.load(f)

    s = d.get("summary", {})
    crash = d.get("crash_analysis", {}) or {}

    rows.append({
        "run": name,
        "instructions_cov_%": s.get("instruction_coverage_pct"),
        "edge_cov_%": s.get("edge_coverage_pct"),
        "functions_exec": f'{s.get("functions_executed")}/{s.get("functions_total")}',
        "risky_calls_exec": f'{s.get("risky_calls_executed")}/{s.get("risky_calls_total")}',
        "dynamic_steps": s.get("dynamic_steps"),
        "crashed": s.get("crashed"),
        "hijack_detected": s.get("hijack_detected"),
        "verdict": crash.get("verdict", ""),
    })

if not rows:
    print("No *_correlated.json files found in output/. Run tracefuse.py first.")
else:
    headers = list(rows[0].keys())

    widths = {h: max(len(h), max(len(str(r[h])) for r in rows)) for h in headers}
    line = " | ".join(h.ljust(widths[h]) for h in headers)
    print(line)
    print("-" * len(line))
    for r in rows:
        print(" | ".join(str(r[h]).ljust(widths[h]) for h in headers))

    with open("output/results_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=headers)
        w.writeheader()
        w.writerows(rows)
    print(f"\nSaved: output/results_summary.csv  ({len(rows)} runs)")
