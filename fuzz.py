#!/usr/bin/env python3
"""Mini-fuzzing loop (Tier-1 feature #1).
Ek binary ko kai chhote, hand-picked inputs se chalata hai (edge cases +
classic attack patterns), har input par poora TRACEFUSE pipeline chalata hai,
aur yeh table banata hai: kaunsa input crash/hijack karta hai.

Usage:
    python3 fuzz.py tests/test4_overflow
    python3 fuzz.py tests/test5_fmtstring --max-inputs 6
"""
import argparse, json, os, subprocess, sys

# Hand-picked inputs: edge cases + classic buffer-overflow / format-string patterns.
# (Random fuzzing nahi, isliye "mini" — lekin ek hi command mein coverage achhi deta hai.)
DEFAULT_INPUTS = [
    ("empty", ""),
    ("short", "hi"),
    ("exact16", "A" * 16),
    ("overflow_24", "A" * 24),
    ("overflow_40", "A" * 40),
    ("overflow_100", "A" * 100),
    ("fmt_leak", "%x %x %x %x %x %x %x %x"),
    ("fmt_write", "%n %n %n"),
    ("mixed", "A" * 20 + "%x%x%x"),
]


def run_one(binary, label, payload, max_steps):
    in_path = f"output/_fuzz_{label}.txt"
    with open(in_path, "w") as f:
        f.write(payload)
    r = subprocess.run(
        [sys.executable, "tracefuse.py", binary, "--stdin", in_path,
         "--label", f"fuzz_{label}", "--max", str(max_steps)],
        capture_output=True, text=True)
    name = os.path.basename(binary) + f"__fuzz_{label}"
    corr_path = f"output/{name}_correlated.json"
    if not os.path.exists(corr_path):
        return {"label": label, "payload": payload, "ok": False,
               "error": (r.stdout + r.stderr)[-300:]}
    s = json.load(open(corr_path))["summary"]
    return {"label": label, "payload": payload, "ok": True,
           "crashed": s.get("crashed", False),
           "hijack": s.get("hijack_detected", False),
           "coverage": s.get("instruction_coverage_pct"),
           "steps": s.get("dynamic_steps")}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--max-inputs", type=int, default=len(DEFAULT_INPUTS))
    ap.add_argument("--max", type=int, default=50000, help="GDB step limit per run")
    a = ap.parse_args()
    os.makedirs("output", exist_ok=True)

    print(f"[fuzz] {a.binary} ko {min(a.max_inputs, len(DEFAULT_INPUTS))} inputs se chalaya ja raha hai...\n")
    results = []
    for label, payload in DEFAULT_INPUTS[:a.max_inputs]:
        print(f"  -> trying '{label}' ({len(payload)} bytes)...")
        results.append(run_one(a.binary, label, payload, a.max))

    print(f"\n{'input':<14}{'len':>5}{'crashed':>9}{'hijack':>8}{'cov%':>7}{'steps':>7}")
    any_hijack = False
    for r in results:
        if not r["ok"]:
            print(f"{r['label']:<14}{'':>5}  ERROR: {r['error']}")
            continue
        flag = "***" if r["hijack"] else ("  !" if r["crashed"] else "")
        print(f"{r['label']:<14}{len(r['payload']):>5}{str(r['crashed']):>9}"
              f"{str(r['hijack']):>8}{str(r['coverage']):>7}{str(r['steps']):>7}  {flag}")
        any_hijack = any_hijack or r["hijack"]

    print()
    if any_hijack:
        print("[fuzz] >>> Kam az kam EK input ne instruction-pointer hijack detect kiya. <<<")
        print("[fuzz] Un inputs ki poori report dekho: output/<binary>__fuzz_<label>_report.html")
    else:
        print("[fuzz] Koi hijack detect nahi hua in inputs se. Zyada/alag patterns try karo "
             "(DEFAULT_INPUTS list mein naye entries add karke).")
