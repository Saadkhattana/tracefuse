"""Part 2: DYNAMIC analysis. Yeh script GDB ke ANDAR chalti hai:
   TF_OUT=output/trace.json TF_START=0x401126 TF_END=0x4011f0 gdb -q -batch -x gdb_trace.py ./binary
"""
import gdb, json, os

OUT   = os.environ.get("TF_OUT", "output/trace.json")
START = int(os.environ["TF_START"], 0)     # .text start
END   = int(os.environ["TF_END"], 0)       # .text end
STDIN = os.environ.get("TF_STDIN")
MAX   = int(os.environ.get("TF_MAX", "200000"))
REGS  = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "eflags"]
M64   = 0xFFFFFFFFFFFFFFFF
# addr -> function name, for ARGUMENT capture at function entry (System V AMD64:
# 1st..4th integer args are rdi, rsi, rdx, rcx). TF_FUNCS: "addr:name,addr:name,..."
FUNCS = {}
for pair in os.environ.get("TF_FUNCS", "").split(","):
    if ":" in pair:
        a, n = pair.split(":", 1)
        FUNCS[int(a, 0)] = n
ARG_REGS = ["rdi", "rsi", "rdx", "rcx"]

def reg(name):
    return int(gdb.parse_and_eval("$" + name)) & M64

def in_text(a):
    return START <= a < END

def read_qword(addr):
    try:
        return int.from_bytes(bytes(gdb.selected_inferior().read_memory(addr, 8)), "little")
    except gdb.MemoryError:
        return None

def snapshot(step):
    r = {n: reg(n) for n in REGS}
    return {"step": step, "rip": reg("rip"), "regs": r, "top": read_qword(r["rsp"])}

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set disable-randomization on")
# SIGSEGV/SIGABRT ko process tak pass NAHI karte (nopass): is se program "stop" ho jata
# hai zinda halat mein (ptrace ke under), to hum crash ke EXACT moment ke registers
# (khaaskar hijacked RIP) parh sakte hain, is se pehle "No registers" error aata tha.
gdb.execute("handle SIGSEGV stop nopass")
gdb.execute("handle SIGABRT stop nopass")
gdb.execute("handle SIGBUS  stop nopass")
gdb.execute("handle SIGILL  stop nopass")
gdb.execute("break *main")      # *main = bilkul pehli instruction (prologue samet)
gdb.execute("run" + (f" < {STDIN}" if STDIN else ""))     # main par ruk jata hai

def flag_stall(pc, rsp, extra_note=""):
    """Jab execution kahin 'atak' jaye (koi progress nahi), stack-top ko bhi
    ASCII ke liye check kar lete hain (bonus evidence), phir crash record karo."""
    top = read_qword(rsp)
    crash_info["crashed"] = True
    crash_info["signal"] = f"stalled: no progress across {STUCK_LIMIT} steps at {hex(pc)}. {extra_note}".strip()
    crash_info["crash_rip"] = hex(pc)
    if top is not None:
        crash_info["stack_top_at_stall"] = hex(top)
    return f"CRASH: execution stalled at {hex(pc)} (rsp={hex(rsp)})"


trace, calls_seen, step, reason = [], [], 0, "max steps"
crash_info = {"crashed": False, "signal": None, "crash_rip": None}
arch = gdb.selected_frame().architecture()

STUCK_LIMIT = 6          # itni dafa laga (rip,rsp) repeat ho to "atka hua" maano
prev_state, stuck_count = None, 0

while step < MAX:
    try:
        pc = reg("rip")
        cur_rsp = reg("rsp")
        state = (pc, cur_rsp)
        # Agar back-to-back (consecutive) iterations mein bilkul yehi (rip, rsp) wapas
        # aa raha hai, to yeh ek NORMAL loop nahi (woh loops ke darmiyan kai instructions
        # chalti hain), balke koi nested GDB "continue" (libc call skip) baar baar
        # yahin wapas phass raha hai — matlab program kahin crash/stuck ho chuka hai
        # jo humari normal detection ne nahi pakda.
        stuck_count = stuck_count + 1 if state == prev_state else 0
        prev_state = state
        if stuck_count >= STUCK_LIMIT:
            reason = flag_stall(pc, cur_rsp)
            break

        asm = arch.disassemble(pc)[0]["asm"]
        if pc in FUNCS:     # function entry: record its call-time arguments
            calls_seen.append({"step": step, "addr": pc, "func": FUNCS[pc],
                               "args": {r: reg(r) for r in ARG_REGS}})
        trace.append(snapshot(step))       # snapshot PEHLE: crash se pehle ka data safe rehta hai
        step += 1
        step_out = gdb.execute("stepi", to_string=True)
    except gdb.error as e:
        reason = "program crashed/ended: " + str(e)[:60]
        break

    # Fatal signal mila? (process ab bhi zinda hai, "nopass" ki wajah se, to registers
    # yahan EXACT crash point par parh sakte hain.)
    if step_out and "signal" in step_out.lower():
        sig_line = next((l for l in step_out.splitlines() if "signal" in l.lower()), step_out.strip())
        crash_info["crashed"] = True
        crash_info["signal"] = sig_line.strip()
        try:
            crash_rip = reg("rip")
            trace.append(snapshot(step))   # crash-site ka poora register snapshot
            step += 1
            crash_info["crash_rip"] = hex(crash_rip)
        except gdb.error:
            pass
        reason = "CRASH: " + sig_line.strip()
        break

    try:
        new_pc = reg("rip")
    except gdb.error as e:
        reason = "program crashed/ended: " + str(e)[:60]
        break
    if not in_text(new_pc):
        if asm.startswith("call"):
            # libc/PLT function: uske andar step nahi karte, return address tak chalao
            try:
                ret = read_qword(reg("rsp"))
                gdb.execute(f"tbreak *{ret}", to_string=True)
                cont_out = gdb.execute("continue", to_string=True)
                # Crash HO SAKTA HAI khud libc ke andar bhi (jaise strcpy ke andar hi
                # fault aa jaye bade overflow se) — is "continue" ke output ko bhi
                # usi tarah check karna zaroori hai jaise upar stepi ke liye kiya.
                if cont_out and "signal" in cont_out.lower():
                    sig_line = next((l for l in cont_out.splitlines() if "signal" in l.lower()),
                                    cont_out.strip())
                    crash_info["crashed"] = True
                    crash_info["signal"] = sig_line.strip()
                    try:
                        crash_rip = reg("rip")
                        trace.append(snapshot(step)); step += 1
                        crash_info["crash_rip"] = hex(crash_rip)
                    except gdb.error:
                        pass
                    reason = "CRASH (inside libc call): " + sig_line.strip()
                    break
            except gdb.error as e:
                reason = "program crashed in libc call: " + str(e)[:50]
                break
        else:
            # .text se bahar gaye (ret/jmp se). ZAROORI: yahan turant "program khatam"
            # maan kar ruk jana GALAT hai — agar yeh ek hijacked return address hai
            # (jaise buffer overflow se), to CPU abhi tak crash nahi hua, kyunke 'ret'
            # ne sirf RIP register set kiya hai, abhi us address ko FETCH karne ki
            # koshish nahi hui. Isliye khud check karte hain: kya new_pc par memory
            # mapped/readable hai? Agar NAHI, to yehi hijack ka saboot hai, aur crash
            # hone ka intezar kiye baghair hum isay abhi record kar sakte hain.
            try:
                gdb.selected_inferior().read_memory(new_pc, 1)
                readable = True
            except (gdb.MemoryError, gdb.error):
                readable = False

            if readable:
                reason = "left program code at %#x (normal return, e.g. into libc)" % new_pc
                break
            else:
                # Hijack confirmed: RIP ek unmapped/invalid address par hai.
                crash_info["crashed"] = True
                crash_info["signal"] = ("predicted SIGSEGV: return/jump target %#x "
                                        "is unmapped memory" % new_pc)
                crash_info["crash_rip"] = hex(new_pc)
                trace.append(snapshot(step))   # is RIP ke saath snapshot (crash-site)
                step += 1
                reason = "CRASH: RIP hijacked to unmapped address %#x" % new_pc
                break

os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
with open(OUT, "w") as f:
    json.dump({"reason": reason, "steps": len(trace), "trace": trace,
               "calls_seen": calls_seen, "crash_info": crash_info}, f)
print(f"[trace] {len(trace)} instructions traced ({reason}) -> {OUT}")
try:
    gdb.execute("kill", to_string=True)
except gdb.error:
    pass
try:
    gdb.execute("quit")
except gdb.error:
    pass
