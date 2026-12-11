"""Part 4: structured HTML report."""
import json, sys, html

def make_report(static, corr, out):
    s, info = corr["summary"], static["info"]
    h = ["<html><head><meta charset='utf-8'><title>TRACEFUSE Report</title><style>",
         "body{font-family:sans-serif;margin:30px}table{border-collapse:collapse}",
         "td,th{border:1px solid #999;padding:4px 8px;font-size:13px}",
         ".y{background:#d4f5d4}.n{background:#f8d4d4}"
         ".crash{background:#ffe0e0;border:2px solid #c00;padding:12px;margin:10px 0}"
         "</style></head><body>",
         f"<h1>TRACEFUSE Report</h1><h2>Binary info</h2><p>File: {html.escape(info['file'])}<br>"
         f"Arch: {info['arch']} | Entry: {info['entry']}<br>Imports: {', '.join(info['imports'])}</p>",
         "<h2>Summary</h2><table>"]
    for k, v in s.items():
        h.append(f"<tr><th>{k}</th><td>{v}</td></tr>")
    h.append("</table>")
    ca = corr.get("crash_analysis") or {}
    if ca.get("crashed"):
        box_class = "crash" if ca.get("hijack_detected") else ""
        title = "⚠ CRASH + INSTRUCTION-POINTER HIJACK DETECTED" if ca.get("hijack_detected") else "Program crashed"
        h.append(f"<div class='{box_class}'><h2>{title}</h2>"
                 f"<p>Signal: {html.escape(ca.get('signal') or '')}<br>"
                 f"Crash RIP: {ca.get('crash_rip')}<br>"
                 f"ASCII ratio of RIP bytes: {ca.get('ascii_ratio')} "
                 f"(preview: '{html.escape(ca.get('ascii_preview') or '')}')<br>"
                 f"<b>Verdict:</b> {html.escape(ca.get('verdict') or '')}</p></div>")
    h.append("<h2>Risky calls</h2><table><tr><th>Addr</th><th>Func</th><th>Call</th><th>Note</th></tr>")
    for u in static["unsafe_calls"]:
        h.append(f"<tr><td>{hex(u['addr'])}</td><td>{u['func']}</td><td>{u['call']}</td><td>{u['note']}</td></tr>")
    h.append("</table><h2>Function coverage</h2><table><tr><th>Function</th><th>Executed</th><th>Total</th><th>%</th></tr>")
    for f in corr["func_cov"]:
        h.append(f"<tr><td>{f['func']}</td><td>{f['executed']}</td><td>{f['total']}</td><td>{f['coverage']}</td></tr>")
    h.append("</table><h2>Call graph (static calls + runtime proof)</h2>"
             "<table><tr><th>Caller</th><th>Callee</th><th>Kind</th><th>Addr</th>"
             "<th>Executed</th><th>Times</th><th>Sample args (entry)</th></tr>")
    for c in corr.get("call_graph", []):
        cl = "y" if c["executed"] else "n"
        args = ", ".join(f"{k}={v}" for k, v in c.get("sample_args", {}).items())
        h.append(f"<tr class='{cl}'><td>{c['caller']}</td><td>{c['callee']}</td><td>{c['kind']}</td>"
                 f"<td>{c['addr']}</td><td>{c['executed']}</td><td>{c['times']}</td><td>{html.escape(args)}</td></tr>")
    h.append("</table><h2>Static + Dynamic table</h2><table><tr><th>Addr</th><th>Func</th><th>Instruction</th>"
             "<th>Times</th><th>RSP delta</th><th>RAX</th><th>RSP</th><th>RBP</th></tr>")
    for r in corr["rows"]:
        c = "y" if r["executed"] else "n"
        h.append(f"<tr class='{c}'><td>{r['addr']}</td><td>{r['func']}</td><td>{html.escape(r['instruction'])}</td>"
                 f"<td>{r['times']}</td><td>{r['rsp_delta'] if r['rsp_delta'] is not None else ''}</td>"
                 f"<td>{r['rax'] or ''}</td><td>{r['rsp'] or ''}</td><td>{r['rbp'] or ''}</td></tr>")
    h.append("</table></body></html>")
    open(out, "w").write("\n".join(h))

if __name__ == "__main__":
    st = json.load(open("output/static.json")); co = json.load(open("output/correlated.json"))
    out = sys.argv[1] if len(sys.argv) > 1 else "output/report.html"
    make_report(st, co, out); print("[report] ->", out)
