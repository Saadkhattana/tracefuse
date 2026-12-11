#!/usr/bin/env python3
"""Main CLI:  python3 tracefuse.py tests/test1 [--stdin input.txt]
   Pipeline: static -> GDB trace -> correlate -> report"""
import argparse, json, os, subprocess, sys, time
from static_analysis import analyze
from correlate import correlate
from report import make_report

ap = argparse.ArgumentParser()
ap.add_argument("binary"); ap.add_argument("--stdin"); ap.add_argument("--max", default="200000")
ap.add_argument("--label", help="output files ko <binary>__<label> ke naam se save karo, "
                "taake isi binary ke alag-alag inputs wale runs ek doosre ko overwrite na karen "
                "(e.g. --label safe, --label attack)")
a = ap.parse_args()
name = os.path.basename(a.binary)
if a.label:
    name = f"{name}__{a.label}"
os.makedirs("output", exist_ok=True)
t0 = time.time()

print("[1/4] static analysis...")
st = analyze(a.binary)
json.dump(st, open(f"output/{name}_static.json", "w"), indent=1)
t_static = time.time() - t0

print("[2/4] dynamic tracing with GDB...")
funcs_str = ",".join(f'{fn["addr"]}:{fn["name"]}' for fn in st["functions"])
env = dict(os.environ, TF_OUT=f"output/{name}_trace.json", TF_MAX=a.max,
           TF_START=str(st["info"]["text_start"]), TF_END=str(st["info"]["text_end"]),
           TF_FUNCS=funcs_str)
if a.stdin: env["TF_STDIN"] = a.stdin
t1 = time.time()
r = subprocess.run(["gdb", "-q", "-batch", "-x", "gdb_trace.py", a.binary],
                   env=env, capture_output=True, text=True)
if r.returncode != 0 or not os.path.exists(env["TF_OUT"]):
    sys.exit("GDB failed:\n" + r.stdout + r.stderr)
t_dyn = time.time() - t1
tr = json.load(open(env["TF_OUT"]))

print("[3/4] correlating...")
co = correlate(st, tr)
co["summary"]["static_time_s"] = round(t_static, 2)
co["summary"]["trace_time_s"] = round(t_dyn, 2)
json.dump(co, open(f"output/{name}_correlated.json", "w"), indent=1)

print("[4/4] report...")
make_report(st, co, f"output/{name}_report.html")
print(json.dumps(co["summary"], indent=1))
print(f"\nDone. Open output/{name}_report.html  or run: streamlit run app.py")
