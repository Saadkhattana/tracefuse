"""Part 1: STATIC analysis (binary ko chalaye baghair). PyELFTools + Capstone."""
import bisect, json, sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

CRT = {"_start", "_dl_relocate_static_pie", "deregister_tm_clones",
       "register_tm_clones", "__do_global_dtors_aux", "frame_dummy"}  # compiler ka startup code
UNSAFE = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf",
          "system", "read", "memcpy", "printf", "puts"}
RISKY_NOTE = {"gets": "no bounds check", "strcpy": "no bounds check",
              "strcat": "no bounds check", "sprintf": "no bounds check",
              "scanf": "check %s width", "system": "command exec",
              "printf": "check format string", "memcpy": "check length",
              "read": "check length", "vsprintf": "no bounds check",
              "puts": "low risk"}


def plt_map(elf):
    """PLT slot address -> imported function name (e.g. 0x401030 -> 'printf')."""
    result = {}
    dynsym = elf.get_section_by_name(".dynsym")
    rela = elf.get_section_by_name(".rela.plt")
    if not dynsym or not rela:
        return result
    names = [dynsym.get_symbol(r["r_info_sym"]).name for r in rela.iter_relocations()]
    sec = elf.get_section_by_name(".plt.sec")
    if sec is not None:
        base, first = sec["sh_addr"], 0
    else:
        base, first = elf.get_section_by_name(".plt")["sh_addr"], 1  # PLT0 skip
    for i, n in enumerate(names):
        result[base + 16 * (i + first)] = n
    return result


def analyze(path):
    with open(path, "rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        text_start, text_size = text["sh_addr"], text["sh_size"]
        code = text.data()
        plt = plt_map(elf)

        info = {
            "file": path,
            "arch": elf["e_machine"],
            "class": elf["e_ident"]["EI_CLASS"],
            "type": elf["e_type"],
            "entry": hex(elf["e_entry"]),
            "text_start": text_start,
            "text_end": text_start + text_size,
            "sections": [{"name": s.name, "addr": hex(s["sh_addr"]), "size": s["sh_size"]}
                         for s in elf.iter_sections() if s.name],
            "imports": sorted(set(plt.values())),
        }

        # functions from symbol table (only those inside .text of the user binary)
        symtab = elf.get_section_by_name(".symtab")
        funcs = []
        for s in symtab.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                a = s["st_value"]
                if text_start <= a < text_start + text_size and s.name not in CRT:
                    funcs.append({"name": s.name, "addr": a, "size": s["st_size"]})
        funcs.sort(key=lambda x: x["addr"])

    # address -> containing function, for ANY address (even forward references),
    # via binary search over the (already address-sorted) function list.
    starts = [fn["addr"] for fn in funcs]

    def func_at(addr):
        i = bisect.bisect_right(starts, addr) - 1
        if i >= 0 and funcs[i]["addr"] <= addr < funcs[i]["addr"] + funcs[i]["size"]:
            return funcs[i]["name"]
        return None

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    instructions, edges, unsafe_calls, calls = [], [], [], []
    func_of = {}  # instruction address -> function name

    for fn in funcs:
        off = fn["addr"] - text_start
        chunk = code[off: off + fn["size"]]
        insns = list(md.disasm(chunk, fn["addr"]))
        for ins in insns:
            func_of[ins.address] = fn["name"]
        for k, ins in enumerate(insns):
            nxt = insns[k + 1].address if k + 1 < len(insns) else None
            m, ops = ins.mnemonic, ins.op_str
            instructions.append({"addr": ins.address, "func": fn["name"],
                                 "mnemonic": m, "ops": ops})
            target = None
            if m.startswith("j") or m == "call":
                try:
                    target = int(ops, 16)
                except ValueError:
                    target = None
            if m == "call" and target in plt:
                name = plt[target]
                instructions[-1]["ops"] = f"{ops} <{name}@plt>"
                calls.append({"addr": ins.address, "caller": fn["name"],
                              "callee": name, "kind": "external"})
                if name in UNSAFE:
                    unsafe_calls.append({"addr": ins.address, "func": fn["name"],
                                         "call": name, "note": RISKY_NOTE.get(name, "")})
            elif m == "call" and target is not None:
                callee = func_at(target)
                if callee:
                    instructions[-1]["ops"] = f"{ops} <{callee}>"
                    calls.append({"addr": ins.address, "caller": fn["name"],
                                  "callee": callee, "kind": "internal"})
            # intra-function control flow edges
            if m == "ret":
                continue
            if m == "jmp" and target is not None:
                edges.append((ins.address, target))
            elif m.startswith("j") and target is not None:   # conditional
                edges.append((ins.address, target))
                if nxt: edges.append((ins.address, nxt))
            elif nxt:
                edges.append((ins.address, nxt))

    return {"info": info, "functions": funcs, "instructions": instructions,
            "edges": edges, "unsafe_calls": unsafe_calls, "calls": calls}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: python3 static_analysis.py <binary> [out.json]")
    res = analyze(sys.argv[1])
    out = sys.argv[2] if len(sys.argv) > 2 else "output/static.json"
    json.dump(res, open(out, "w"), indent=1)
    print(f"[static] {len(res['functions'])} functions, {len(res['instructions'])} instructions, "
          f"{len(res['unsafe_calls'])} risky calls -> {out}")
