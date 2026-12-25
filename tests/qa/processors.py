import json
import signal
import subprocess
import time

from harness import ENV, GD, Q, check, fn_of, gd, insns, jl, record, summary

# Expected NOP encodings (memory byte order) per program. Patching builds
# Ghidra's assembler for the language (up to a minute per language), so
# only these are patched (Thumb's depends on the mode); the rest share the code.
NOPS = {
    "thumb": {"00bf", "af f3 00 80".replace(" ", "")},
    "mips": {"00000000"},
    "coff_x64": {"90"},
}
for prog in ("aarch64", "arm", "thumb", "mips", "riscv64", "coff_x64"):
    P = ["-d", f"cross:{prog}"]
    check(
        f"[{prog}] dec qa_crc32",
        ["dec", "qa_crc32", *P],
        pred=lambda o, e: "qa_crc32" in o and ("for" in o or "while" in o or "do" in o) or o[:200],
    )
    check(
        f"[{prog}] dec qa_classify",
        ["dec", "qa_classify", *P],
        pred=lambda o, e: "qa_classify" in o and "WARNING: Could not" not in o or o[:200],
    )
    check(
        f"[{prog}] dis qa_add",
        ["dis", "qa_add", *P, "-n", "3"],
        pred=lambda o, e: len(insns(o)) == 3 and "?" not in o or o,
    )
    check(
        f"[{prog}] find crypto (endianness)",
        ["find", "crypto", *P],
        pred=lambda o, e: all(k in o for k in ["SHA-256 round constants", "AES S-box"]) or o[:300],
    )
    check(
        f"[{prog}] find const (byte order)",
        ["find", "const", "0x428a2f98", *P],
        pred=lambda o, e: o.strip() != "" or "no hits",
    )
    # movz/movk, movw/movt, lui/ori, lui/addi: the value only exists in a register
    check(
        f"[{prog}] find const built in code",
        ["find", "const", "0xEDB88320", *P],
        pred=lambda o, e: any(fn_of(r) == "qa_crc32" for r in jl(o)) or o[:200],
    )
    if prog not in NOPS:
        continue
    # NOP the first instruction of qa_fib and verify the encoding
    code, out, err, _ = gd("dis", "qa_fib", *P, "-n", "1", "-o", "json")
    try:
        first = json.loads(out)[0]
    except Exception:
        first = None
    if first:
        a = first["address"]
        check(f"[{prog}] patch nop {first['mnemonic']}", ["patch", "nop", a, *P])

        def nop_ok(o, e, nops=NOPS[prog], prog=prog):
            h = json.loads(o)["hex"].replace(" ", "").lower()
            # any whole number of a valid nop encoding
            return (
                any(len(h) % len(x) == 0 and h == x * (len(h) // len(x)) for x in nops)
                or f"bytes {h} not a NOP for {prog}"
            )

        check(
            f"[{prog}]   NOP encoding", ["mem", "read", a, str(len(first["bytes"]) // 2), *P, "-o", "json"], pred=nop_ok
        )
        check(f"[{prog}]   disassembles as NOP", ["dis", a, *P, "-n", "1"], pred=lambda o, e: "nop" in o.lower() or o)
    else:
        record(False, f"[{prog}] dis -o json", 0, out[:200])

# ── big program: > 1000 rows, sorting, decompile timing ──
B = ["-d", "big:bash"]
check("[bash] fn ls --count == info", ["fn", "ls", "--count", *B], pred=lambda o, e: int(o) > 1000 or o)
check(
    "[bash] sort over all rows",
    ["fn", "ls", "--sort", "-size", "--limit", "1", *B, "-o", "json"],
    pred=lambda o, e: (
        json.loads(o)[0]["size"] >= max(r["size"] for r in jl(gd("fn", "ls", "--limit", "0", *B)[1])) or o
    ),
)
check("[bash] strings > 1000", ["str", "ls", "--count", *B], pred=lambda o, e: int(o) > 1000 or o)
check("[bash] dec main", ["dec", "main", *B], pred=lambda o, e: "main" in o or o[:200])
check("[bash] cg callers of xmalloc", ["cg", "callers", "xmalloc", *B, "--count"], pred=lambda o, e: int(o) >= 5 or o)
# main calls it twice; the _getenv thunk's own jump is not a call site.
check("[bash] find calls getenv", ["find", "calls", "getenv", *B, "--count"], pred=lambda o, e: int(o) >= 2 or o)

# ── a long job: Ctrl-C cancels it in the bridge ──
analyze = subprocess.Popen(
    [GD, "open", "--analyze", *B], env=ENV, cwd=Q, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
)
running = False
for _ in range(150):
    time.sleep(0.2)
    rows = [r for r in jl(gd("status")[1]) if r.get("project") == "big"]
    if rows and rows[0].get("busy") == "analyze":
        running = True
        break
record(running, "[bash] status shows the analysis", 0, "" if running else "never busy")
t0 = time.time()
analyze.send_signal(signal.SIGINT)
try:
    out, err = analyze.communicate(timeout=600)
except subprocess.TimeoutExpired:
    analyze.kill()
    out, err = analyze.communicate()
ms = int((time.time() - t0) * 1000)
ok = analyze.returncode not in (0, None) and "cancel" in err.lower()
record(ok, "[bash] Ctrl-C cancels it", ms, "" if ok else f"exit {analyze.returncode}: {err[-300:]}")
check("[bash] bridge healthy after cancel", ["fn", "ls", "--count", *B], pred=lambda o, e: int(o) > 1000 or o)
check("[bash] nothing left running", ["status"], pred=lambda o, e: not any(r.get("busy") for r in jl(o)) or o)
summary()
