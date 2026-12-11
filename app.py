"""Part 5: Streamlit GUI.  Run: streamlit run app.py"""
import glob, json, os
import pandas as pd, streamlit as st
import networkx as nx, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

st.set_page_config(page_title="TRACEFUSE", layout="wide")
st.title("TRACEFUSE-Lite: Static + Dynamic Binary Analysis")

files = sorted(glob.glob("output/*_correlated.json"))
if not files:
    st.warning("Pehle `python3 tracefuse.py tests/test1` chalao."); st.stop()
name = st.sidebar.selectbox("Binary", [os.path.basename(f).replace("_correlated.json", "") for f in files])
co = json.load(open(f"output/{name}_correlated.json"))
sta = json.load(open(f"output/{name}_static.json"))
df = pd.DataFrame(co["rows"])

tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs(
    ["Summary", "Static+Dynamic table", "Coverage", "CFG", "Risky calls",
     "Call graph", "Compare two runs"])

with tab1:
    s = co["summary"]
    ca = co.get("crash_analysis") or {}
    if ca.get("crashed"):
        if ca.get("hijack_detected"):
            st.error(f"⚠ **CRASH + INSTRUCTION-POINTER HIJACK DETECTED**\n\n"
                    f"Signal: {ca.get('signal')}  \n"
                    f"Crash RIP: `{ca.get('crash_rip')}`  \n"
                    f"ASCII preview of RIP bytes: `{ca.get('ascii_preview')}`  \n\n"
                    f"**Verdict:** {ca.get('verdict')}")
        else:
            st.warning(f"Program crashed ({ca.get('signal')}), lekin RIP printable ASCII nahi — "
                      f"manually confirm karo ke yeh overflow hai ya kuch aur.")
    c = st.columns(4)
    c[0].metric("Instruction coverage %", s["instruction_coverage_pct"])
    c[1].metric("Edge coverage %", s["edge_coverage_pct"])
    c[2].metric("Dynamic steps", s["dynamic_steps"])
    c[3].metric("Functions executed", f'{s["functions_executed"]}/{s["functions_total"]}')
    st.json(sta["info"]["imports"]); st.json(s)

with tab2:
    fn = st.selectbox("Function", ["(all)"] + sorted(df["func"].unique()))
    only = st.checkbox("Sirf executed instructions")
    d = df if fn == "(all)" else df[df["func"] == fn]
    if only: d = d[d["executed"]]
    st.dataframe(d, use_container_width=True, height=500)

with tab3:
    fc = pd.DataFrame(co["func_cov"]).set_index("func")
    st.bar_chart(fc["coverage"]); st.dataframe(fc)

with tab4:
    fn = st.selectbox("Function CFG", sorted(df["func"].unique()), key="cfg")
    addrs = {int(a, 16) for a in df[df["func"] == fn]["addr"]}
    taken = {tuple(e) for e in co["edges_taken"]}
    G = nx.DiGraph()
    for a, b in sta["edges"]:
        if a in addrs and b in addrs: G.add_edge(a, b)
    exe = {int(a, 16) for a in df[df["executed"]]["addr"]}
    fig, ax = plt.subplots(figsize=(10, 7))
    pos = nx.spring_layout(G, seed=1, k=0.8)
    nx.draw_networkx_nodes(G, pos, node_size=120, ax=ax,
                           node_color=["green" if n in exe else "lightcoral" for n in G])
    nx.draw_networkx_edges(G, pos, ax=ax, arrows=True, edge_color=["green" if e in taken else "gray" for e in G.edges])
    ax.set_title("Green = executed, Red = never executed"); ax.axis("off")
    st.pyplot(fig)

with tab5:
    st.dataframe(pd.DataFrame(sta["unsafe_calls"]))

with tab6:
    st.caption("Static call graph: kis function ne kis function/libc-call ko call kiya, "
               "aur runtime trace ne isay confirm kiya ya nahi. Green = call asal mein hua.")
    cg = pd.DataFrame(co.get("call_graph", []))
    if cg.empty:
        st.info("Is binary mein koi function-to-function call nahi mila.")
    else:
        only_internal = st.checkbox("Sirf internal (apne functions ke) calls dikhao", value=True)
        d = cg[cg["kind"] == "internal"] if only_internal else cg
        st.dataframe(d, use_container_width=True)
        # chhota directed graph: caller -> callee, executed calls green
        G = nx.DiGraph()
        for _, r in cg.iterrows():
            if r["kind"] == "internal":
                G.add_edge(r["caller"], r["callee"], executed=r["executed"])
        if len(G):
            fig, ax = plt.subplots(figsize=(8, 5))
            pos = nx.spring_layout(G, seed=2, k=1.2)
            colors = ["green" if G[u][v]["executed"] else "lightcoral" for u, v in G.edges]
            nx.draw(G, pos, ax=ax, with_labels=True, node_color="#cfe3ff",
                   node_size=1400, font_size=8, arrows=True, edge_color=colors)
            st.pyplot(fig)

with tab7:
    st.caption("Ek hi binary ko DO alag inputs se chalao (jaise normal vs attack input), "
               "phir unke coverage aur stack ka farq yahan dekho.")
    others = [f for f in [os.path.basename(x).replace("_correlated.json", "") for x in files] if f != name]
    if not others:
        st.info("Compare karne ke liye kam az kam 2 runs chahiye (same binary, alag input se "
               "do dafa chalao, har dafa naye --stdin ke saath, alag output name se).")
    else:
        other = st.selectbox("Doosra run", others)
        co2 = json.load(open(f"output/{other}_correlated.json"))
        s1, s2 = co["summary"], co2["summary"]
        cols = st.columns(2)
        cols[0].markdown(f"**{name}**"); cols[1].markdown(f"**{other}**")
        for k in ["instruction_coverage_pct", "edge_coverage_pct", "dynamic_steps", "functions_executed"]:
            cols[0].metric(k, s1.get(k)); cols[1].metric(k, s2.get(k))
        a1 = {r["addr"] for r in co["rows"] if r["executed"]}
        a2 = {r["addr"] for r in co2["rows"] if r["executed"]}
        only1 = a1 - a2
        only2 = a2 - a1
        st.write(f"Sirf **{name}** mein chali ({len(only1)} instructions):", sorted(only1)[:30])
        st.write(f"Sirf **{other}** mein chali ({len(only2)} instructions):", sorted(only2)[:30])
