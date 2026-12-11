"""Part 3: CORRELATION. Static + dynamic ko address se jorna (project ka core)."""
import json, sys
from collections import Counter, defaultdict


def correlate(static, trace):
    ins = static["instructions"]
    steps = trace["trace"]
    count = Counter(s["rip"] for s in steps)
    first = {}
    prev_rsp = None; prev_addr = None
    delta = {}
    for s in steps:
        a = s["rip"]
        if a not in first:
            first[a] = s
        # rsp change = pichle step ki instruction ne stack kitna hilaya
        if prev_rsp is not None and prev_addr is not None:
            delta.setdefault(prev_addr, s["regs"]["rsp"] - prev_rsp)
        prev_rsp, prev_addr = s["regs"]["rsp"], a
    # 'prev_addr' pehle step par define karne ke liye
    rows = []
    for i in ins:
        a = i["addr"]
        f = first.get(a)
        rows.append({
            "addr": hex(a), "func": i["func"],
            "instruction": f'{i["mnemonic"]} {i["ops"]}'.strip(),
            "executed": a in count, "times": count.get(a, 0),
            "rsp_delta": delta.get(a),
            "rax": hex(f["regs"]["rax"]) if f else None,
            "rsp": hex(f["regs"]["rsp"]) if f else None,
            "rbp": hex(f["regs"]["rbp"]) if f else None,
            "stack_top": hex(f["top"]) if f and f["top"] is not None else None,
        })

    # per-function coverage
    per = defaultdict(lambda: [0, 0])
    for r in rows:
        per[r["func"]][1] += 1
        per[r["func"]][0] += r["executed"]
    func_cov = [{"func": k, "executed": v[0], "total": v[1],
                 "coverage": round(100 * v[0] / v[1], 1)} for k, v in per.items()]

    # edge coverage: static edges vs observed edges (same function only)
    func_of = {int(r["addr"], 16): r["func"] for r in rows}
    observed = set()
    for a, b in zip(steps, steps[1:]):
        x, y = a["rip"], b["rip"]
        if func_of.get(x) and func_of.get(x) == func_of.get(y):
            observed.add((x, y))
    static_edges = {tuple(e) for e in static["edges"]}
    taken = static_edges & observed
    not_taken = static_edges - observed

    # call graph: static "who calls whom" + dynamic proof + sample arguments.
    # external (PLT) calls don't appear in calls_seen (we don't step into libc),
    # so for those we mark executed purely from the call-site instruction count.
    calls_seen = trace.get("calls_seen", [])
    seen_by_func = defaultdict(list)   # function name -> every entry (step, args)
    for c in calls_seen:
        seen_by_func[c["func"]].append(c)
    call_graph = []
    for c in static.get("calls", []):
        a = c["addr"]
        row = {"addr": hex(a), "caller": c["caller"], "callee": c["callee"],
              "kind": c["kind"], "executed": a in count, "times": count.get(a, 0)}
        # best-effort sample args: first recorded entry into the callee function.
        # (if callee is invoked from several call-sites, all sites share this sample
        # since entries aren't tied back to a specific call instruction.)
        occs = seen_by_func.get(c["callee"])
        if c["kind"] == "internal" and occs:
            row["sample_args"] = {k: hex(v) for k, v in occs[0]["args"].items()}
        call_graph.append(row)

    # --- Auto-detect instruction-pointer hijack (return-address overwrite) ---
    # Jab crash hota hai to crash_info["crash_rip"] hi woh address hai jahan CPU
    # jump karne ki koshish kar raha tha. Agar uske bytes "printable ASCII" nikle
    # (jaise 0x41 = 'A'), to yeh seedha saboot hai ke attacker ke diye hue data
    # (string) ne instruction pointer ko control kar liya — classic stack overflow.
    def ascii_ratio(qword):
        if qword is None:
            return 0.0
        b = qword.to_bytes(8, "little")
        return sum(1 for x in b if 0x20 <= x <= 0x7e) / 8

    ci = trace.get("crash_info") or {}
    crash_analysis = None
    if ci.get("crashed"):
        rip_hex = ci.get("crash_rip")
        rip_val = int(rip_hex, 16) if rip_hex else None
        rip_ratio = ascii_ratio(rip_val)

        # "stuck" detection ke case mein crash_rip khud ek valid code address ho
        # sakta hai (jahan execution atak gaya), asal saboot stack ke top mein
        # hota hai ([rsp] par jo return address bannay wala tha). Dono mein se
        # jo zyada "attacker jaisa" (printable ASCII) lage, wohi report karo.
        top_hex = ci.get("stack_top_at_stall")
        top_val = int(top_hex, 16) if top_hex else None
        top_ratio = ascii_ratio(top_val)

        if top_ratio > rip_ratio:
            evidence_val, ratio, source = top_val, top_ratio, "stack top ([rsp])"
        else:
            evidence_val, ratio, source = rip_val, rip_ratio, "instruction pointer (RIP)"

        hijacked = ratio >= 0.75          # 6 ya zyada bytes printable ASCII
        preview = (evidence_val.to_bytes(8, "little").decode("ascii", errors="replace")
                   if evidence_val is not None else None)
        crash_analysis = {
            "crashed": True,
            "signal": ci.get("signal"),
            "crash_rip": rip_hex,
            "stack_top_at_stall": top_hex,
            "evidence_source": source,
            "ascii_ratio": round(ratio, 2),
            "hijack_detected": hijacked,
            "ascii_preview": preview,
            "verdict": (f"Attacker-controlled bytes {source} mein mil gaye "
                       "(classic return-address / stack overflow)." if hijacked else
                       "Crash/stall hua, lekin attacker-controlled bytes ka saboot "
                       "ascii check mein nahi mila — manually trace check karo."),
        }
    else:
        crash_analysis = {"crashed": False}

    tot = len(rows); exe = sum(r["executed"] for r in rows)
    summary = {
        "crashed": crash_analysis["crashed"],
        "hijack_detected": crash_analysis.get("hijack_detected", False),
        "static_instructions": tot,
        "executed_instructions": exe,
        "instruction_coverage_pct": round(100 * exe / tot, 1) if tot else 0,
        "dynamic_steps": len(steps),
        "static_edges": len(static_edges),
        "edges_taken": len(taken),
        "edge_coverage_pct": round(100 * len(taken) / len(static_edges), 1) if static_edges else 0,
        "functions_total": len(func_cov),
        "functions_executed": sum(1 for f in func_cov if f["executed"] > 0),
        "risky_calls_total": len(static["unsafe_calls"]),
        "risky_calls_executed": sum(1 for u in static["unsafe_calls"] if u["addr"] in count),
    }
    return {"summary": summary, "rows": rows, "func_cov": func_cov,
            "edges_taken": [list(e) for e in taken],
            "edges_not_taken": [list(e) for e in not_taken],
            "call_graph": call_graph,
            "crash_analysis": crash_analysis}


if __name__ == "__main__":
    st = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "output/static.json"))
    tr = json.load(open(sys.argv[2] if len(sys.argv) > 2 else "output/trace.json"))
    res = correlate(st, tr)
    out = sys.argv[3] if len(sys.argv) > 3 else "output/correlated.json"
    json.dump(res, open(out, "w"), indent=1)
    print("[correlate]", json.dumps(res["summary"], indent=1))
