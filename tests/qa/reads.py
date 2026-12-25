import json
import os

from harness import Q, check, fn_of, gd, insns, jl, summary
from truth import hx, sym

P = ["-d", "x86:corpus_O0"]
FN = {
    n: sym(n)
    for n in [
        "qa_add",
        "qa_mul",
        "qa_fib",
        "qa_dist2",
        "qa_crc32",
        "qa_classify",
        "qa_mix",
        "qa_apply",
        "qa_compute",
        "main",
    ]
}


def addr(s):
    return int(str(s).split(":")[-1], 16)


# ── bridges ──
gd("info", *P)  # a stale bridge (other build) is restarted here, not by status
check("status", ["status"], pred=lambda o, e: any(r["project"] == "x86" and r.get("ghidra") for r in jl(o)) or o)
check(
    "missing project",
    ["-d", "nosuch:", "info"],
    expect_code=1,
    pred=lambda o, e: "error: no project nosuch" in e and "tip: " in e or e,
)
check("raw (bridge commands)", ["raw", *P], pred=lambda o, e: len(jl(o)) >= 60 or f"{len(jl(o))} rows")

# ── projects / programs ──
check("proj ls", ["proj", "ls"], pred=lambda o, e: {r["name"] for r in jl(o)} >= {"x86", "big", "lib", "cross"} or o)
check("proj ls: programs", ["proj", "ls", "-f", "name=x86"], pred=lambda o, e: jl(o)[0]["programs"] >= 3 or o)
check(
    "ls --all",
    ["ls", "--all", "-f", "project=x86"],
    pred=lambda o, e: {r["name"] for r in jl(o)} >= {"corpus_O0", "corpus_O2s", "ls"} or o,
)
check(
    "ls (a workspace)",
    ["ls"],
    cwd=os.path.join(Q, "x86"),
    pred=lambda o, e: (
        (
            lambda r: (
                r[0]["name"] == "corpus_O0"
                and r[0].get("default") is True
                and {x["name"] for x in r} >= {"corpus_O0", "corpus_O2s", "ls"}
            )
        )(jl(o))
        or o
    ),
)
check(
    "info",
    ["info", *P, "-o", "json"],
    pred=lambda o, e: json.loads(o)["program"] == "corpus_O0" and json.loads(o)["functions"] >= 10 or o,
)
check("info --stats", ["info", "--stats", *P, "-o", "json"], pred=lambda o, e: json.loads(o)["xrefs"] > 0 or o)

# ── analysis of a one-shot-imported program survives a bridge restart ──
L = ["-d", "lib:libz_so"]
gd("close", *L)
check(
    "analysis persists across restart",
    ["fn", "ls", *L, "--sort", "-size", "--limit", "1", "--fields", "size", "-o", "json"],
    pred=lambda o, e: json.loads(o)[0]["size"] > 100 or o,
)

# ── addresses: loc / nearest / name+offset / typed reads (vs nm + source) ──
fib = FN["qa_fib"]
check(
    "addr name+off",
    ["addr", "qa_fib+0x4", *P],
    pred=lambda o, e: (
        (lambda r: r["loc"] == "qa_fib+0x4" and fn_of(r) == "qa_fib" and addr(r["address"]) == fib + 4)(jl(o)[0]) or o
    ),
)
check("addr hex inside fn", ["addr", hex(fib + 1), *P], pred=lambda o, e: jl(o)[0]["function_offset"] == "0x1" or o)
check(
    "addr --fields loc -o ids",
    ["addr", hex(fib + 2), "--fields", "loc", "-o", "ids", *P],
    pred=lambda o, e: o.strip() == "qa_fib+0x2" or o,
)
K = [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5]
check(
    "mem read --as u32 (sha256_k)",
    ["mem", "read", "sha256_k", "--as", "u32", "-n", "8", *P],
    pred=lambda o, e: [int(r["value"], 16) for r in jl(o)] == K or o,
)
check("addr inside table", ["addr", "sha256_k+8", *P], pred=lambda o, e: jl(o)[0]["loc"] == "sha256_k+0x8" or o)
check(
    "address filter numeric",
    ["fn", "ls", *P, "-f", f"address >= {hex(fib)} AND address <= {hex(fib)}"],
    pred=lambda o, e: [r["name"] for r in jl(o)] == ["qa_fib"] or o,
)


# ── functions ──
def fnlist(o, e):
    rows = {r["name"]: addr(r["address"]) for r in jl(o)}
    bad = {k: (hex(v), hex(rows.get(k, 0))) for k, v in FN.items() if rows.get(k) != v}
    return True if not bad else f"mismatch {bad}"


check("fn ls (vs nm)", ["fn", "ls", *P], pred=fnlist)
check(
    "fn ls filter",
    ["fn", "ls", *P, "-f", "name^qa_ AND size>20", "--sort", "-size"],
    pred=lambda o, e: jl(o)[0]["name"] == "qa_classify" or [r["name"] for r in jl(o)],
)
check("fn ls count", ["fn", "ls", *P, "--count"], pred=lambda o, e: int(o) >= 10 or o)
check(
    "fn ls range",
    ["fn", "ls", *P, "--start", hex(sym("qa_add")), "--end", hex(sym("qa_dist2"))],
    pred=lambda o, e: (
        [r["name"] for r in jl(o)] == ["qa_add", "qa_mul", "qa_fib", "qa_dist2"] or [r["name"] for r in jl(o)]
    ),
)
check(
    "fn ls: no prototype unless asked",
    ["fn", "ls", *P, "--limit", "0"],
    pred=lambda o, e: not any("signature" in r for r in jl(o)) or o,
)
check("fn get", ["fn", "get", "qa_dist2", *P, "-o", "json"], pred=lambda o, e: json.loads(o)["name"] == "qa_dist2" or o)
check(
    "fn get by addr",
    ["fn", "get", hex(sym("qa_add")), *P, "-o", "json"],
    pred=lambda o, e: json.loads(o)["name"] == "qa_add" or o,
)
check(
    "fn get FUN_ style",
    ["fn", "get", "FUN_" + hx(sym("qa_add")), *P, "-o", "json"],
    pred=lambda o, e: json.loads(o)["name"] == "qa_add" or o,
)
check(
    "fn get part of a name",
    ["fn", "get", "qa_dist", *P],
    expect_code=1,
    pred=lambda o, e: "tip: " in e and "qa_dist2" in e or e,
)
check("fn gaps", ["fn", "gaps", *P])
check(
    "cg callees (depth 1)",
    ["cg", "callees", "qa_compute", *P],
    pred=lambda o, e: {"qa_add", "qa_mul", "qa_apply"} <= {r.get("name") for r in jl(o)} or o,
)
check(
    "dec qa_add", ["dec", "qa_add", *P], pred=lambda o, e: ("param_1 + param_2" in o or "+" in o) and "qa_add" in o or o
)
check(
    "dec qa_classify (switch)",
    ["dec", "qa_classify", *P],
    pred=lambda o, e: ("switch" in o or "case" in o or '"zero"' in o) or o,
)
check("dec main", ["dec", "main", *P], pred=lambda o, e: "qa_compute" in o and "printf" in o or o)
# Constants in hex, 0-9 as digits: qa_fib(10) is `qa_fib(0xa)`, `v & 1` stays.
check(
    "dec hex constants",
    ["dec", "main", *P],
    pred=lambda o, e: "qa_fib(0xa)" in o and "& 1;" in o and "0x1;" not in o or o,
)
check("dec multi", ["dec", "qa_add", "qa_mul", *P], pred=lambda o, e: "// qa_add @ " in o and "// qa_mul @ " in o or o)
check("dec --json", ["dec", "qa_fib", *P, "--json"], pred=lambda o, e: "qa_fib" in json.dumps(json.loads(o)) or o)
check(
    "dec --grep -C 1",
    ["dec", "main", "--grep", "qa_compute", "-C", "1", *P],
    pred=lambda o, e: any(line.lstrip()[:1].isdigit() and "qa_compute" in line for line in o.splitlines()) or o,
)
check(
    "lvar ls (arguments, locals)",
    ["lvar", "ls", "qa_crc32", *P],
    pred=lambda o, e: {"arg", "local"} <= {r["kind"] for r in jl(o)} or o,
)
check(
    "dis main -n 5",
    ["dis", "main", *P, "-n", "5"],
    pred=lambda o, e: len(insns(o)) == 5 and o.startswith("main:\n") or o,
)
check(
    "dis range",
    ["dis", hex(sym("qa_add")), *P, "--end", hex(sym("qa_mul") - 1)],
    pred=lambda o, e: "RET" in o.upper() or o,
)
check(
    "dis -C 2 (marks the address)",
    ["dis", hex(FN["qa_fib"] + 4), "-C", "2", "-n", "1", *P],
    pred=lambda o, e: [line for line in insns(o) if line.startswith("> ")][0].split()[1] == hx(FN["qa_fib"] + 4) or o,
)
check("dis -o json", ["dis", "qa_add", *P, "-o", "json"], pred=lambda o, e: len(json.loads(o)) > 2 or o)

# ── symbols / types / strings / data ──
check(
    "sym ls filter",
    ["sym", "ls", *P, "-f", "name=qa_marker"],
    pred=lambda o, e: addr(jl(o)[0]["address"]) == sym("qa_marker") or o,
)
check("addr", ["addr", "qa_counter", *P, "-o", "json"], pred=lambda o, e: hx(sym("qa_counter")) in o or o)
check("type ls --limit", ["type", "ls", *P, "--limit", "3"], pred=lambda o, e: len(jl(o)) == 3 or o)
check("type get int", ["type", "get", "int", *P, "-o", "json"], pred=lambda o, e: '"length": 4' in o or o)
check("str ls marker", ["str", "ls", *P, "-f", "value~gd-qa-marker"], pred=lambda o, e: len(jl(o)) == 1 or o)
check(
    "str ls --refs",
    ["str", "ls", "gd-qa-marker-string", "--refs", *P],
    pred=lambda o, e: any(fn_of(x) for r in jl(o) for x in r.get("refs", [])) or o,
)
check(
    "find str --refs",
    ["find", "str", "gd-qa-marker-string", "--refs", *P],
    pred=lambda o, e: any(fn_of(x) for r in jl(o) for x in r.get("refs", [])) or o,
)


# qa_dist2(struct point *p): p->x, p->y → loads of 4 bytes at +0 and +4 off one base
def dist_refs(o, e):
    rows = [r for r in jl(o) if r["kind"] == "load"]
    acc = {(r["offset"], r["size"]) for r in rows}
    bases = {r["base"] for r in rows if r["offset"] in ("0x0", "0x4")}
    return ({("0x0", 4), ("0x4", 4)} <= acc and len(bases) == 1) or o


check("fn mem (struct loads)", ["fn", "mem", "qa_dist2", *P], pred=dist_refs)
check(
    "fn mem (global)", ["fn", "mem", "qa_compute", *P, "-f", "base~qa_counter"], pred=lambda o, e: len(jl(o)) >= 1 or o
)
check(
    "sym ls PATTERN -f import",
    ["sym", "ls", "print", "-f", "import", *P],
    pred=lambda o, e: [r["name"] for r in jl(o)] == ["printf"] or o,
)
check(
    "fn ls PATTERN -f",
    ["fn", "ls", "qa_", "-f", "size > 60", *P],
    pred=lambda o, e: o and all(r["name"].startswith("qa_") and r["size"] > 60 for r in jl(o)) or o,
)
check(
    "imports",
    ["sym", "ls", "-f", "import", "--limit", "0", *P],
    pred=lambda o, e: {"printf", "puts"} <= {r["name"] for r in jl(o)} or o,
)
check("exports (none for exe)", ["sym", "ls", "-f", "export", "--count", *P], pred=lambda o, e: o.strip() == "0" or o)
check(
    "exports (a library)",
    ["sym", "ls", "-f", "export", "--limit", "0", "-d", "lib:libz_so"],
    pred=lambda o, e: {"crc32", "inflate", "deflate"} <= {r["name"] for r in jl(o)} or o[:300],
)
check("mem map", ["mem", "map", *P], pred=lambda o, e: ".text" in o or o)
check(
    "mem read",
    ["mem", "read", hex(sym("aes_sbox")), "4", *P, "-o", "json"],
    pred=lambda o, e: "637c777b" in o.replace(" ", "").lower() or o,
)

# ── xrefs / graph ──
check("xref to qa_add", ["xref", "to", "qa_add", *P], pred=lambda o, e: o.strip() != "" or o)
check("xref from main", ["xref", "from", "main", *P], pred=lambda o, e: "qa_compute" in o or o)
check(
    "xref to a global (data refs)",
    ["xref", "to", "qa_counter", *P],
    pred=lambda o, e: any(fn_of(r) == "qa_compute" for r in jl(o)) and all("call" not in r["kind"] for r in jl(o)) or o,
)
check(
    "info --stats counts every xref",
    ["info", "--stats", "-d", "x86:ls", "-o", "json"],
    pred=lambda o, e: json.loads(o)["xrefs"] > 1000 or o,
)
check("cg callers", ["cg", "callers", "qa_add", *P], pred=lambda o, e: "qa_compute" in o or o)
check("cg callees", ["cg", "callees", "main", *P], pred=lambda o, e: "qa_compute" in o or o)
check("cg dot", ["cg", "dot", *P], pred=lambda o, e: o.lstrip().startswith("digraph") or o[:200])

# ── find ──
check("find str", ["find", "str", "password", *P], pred=lambda o, e: "Enter password" in o or o)
check("find bytes", ["find", "bytes", "637c777b", *P], pred=lambda o, e: hx(sym("aes_sbox")) in o or o)
check("find calls", ["find", "calls", "printf", *P], pred=lambda o, e: "main" in {fn_of(r) for r in jl(o)} or o)
check(
    "  -f function (left out of the rows, still filtered on)",
    ["find", "calls", "printf", "-f", "function = main", *P],
    pred=lambda o, e: jl(o) and all(fn_of(r) == "main" for r in jl(o)) or o,
)
check(
    "find const 0xEDB88320 (operand)",
    ["find", "const", "0xEDB88320", *P],
    pred=lambda o, e: any(fn_of(r) == "qa_crc32" and "edb88320" in r.get("text", "") for r in jl(o)) or o,
)
check("find const 64-bit", ["find", "const", "0xDEADBEEFCAFEBABE", *P], pred=lambda o, e: o.strip() != "" or "no hits")
check("find insn", ["find", "insn", "IMUL", *P], pred=lambda o, e: o.strip() != "" or "no hits")
check(
    "find insn --regex",
    ["find", "insn", "--regex", "^IMUL ", *P],
    pred=lambda o, e: len(jl(o)) == len(jl(gd("find", "insn", "imul", *P)[1])) > 0 or o,
)
check(
    "find crypto",
    ["find", "crypto", *P],
    pred=lambda o, e: (
        all(k in o for k in ["SHA-256 round constants", "AES S-box", "CRC-32 polynomial (reflected)"]) or o
    ),
)
check(
    "  crypto names by word",
    ["find", "crypto", *P, "-f", "kind=name"],
    pred=lambda o, e: {fn_of(r): r["algorithm"] for r in jl(o)}.get("qa_crc32") == "name contains 'crc32'" or o,
)

# ── diff ──
check("diff fn", ["diff", "fn", "qa_add", "qa_mul", *P], pred=lambda o, e: o.strip() != "" or "empty")
check(
    "diff fn --stat",
    ["diff", "fn", "qa_add", "qa_mul", "--stat", *P, "-o", "compact"],
    pred=lambda o, e: "similarity" in o or o,
)

summary()
