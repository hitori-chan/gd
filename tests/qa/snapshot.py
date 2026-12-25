"""Golden snapshot of the read-only bridge commands (via `gd raw`).
usage: snapshot.py <outdir>     (then: diff -r before after)"""

import json
import os
import subprocess
import sys

from harness import ENV, GD, Q

OUT = sys.argv[1]
# Timing, ids, paths, and bridge session state (current/cached program,
# unsaved changes) that earlier runs leave behind.
VOLATILE = {
    "pid",
    "started",
    "elapsed_ms",
    "duration_ms",
    "waiting_ms",
    "started_ms",
    "id",
    "job_id",
    "path",
    "changed",
}


def norm(v):
    if isinstance(v, dict):
        return {k: norm(x) for k, x in sorted(v.items()) if k not in VOLATILE}
    if isinstance(v, list):
        return [norm(x) for x in v]
    return v


def raw(proj, prog, cmd, args):
    p = subprocess.run(
        [GD, "raw", cmd, json.dumps(args), "-d", f"{proj}:{prog}", "-o", "json"],
        capture_output=True,
        text=True,
        timeout=900,
        env=ENV,
        cwd=Q,
    )
    if p.returncode != 0:
        return {"__error__": p.stderr.strip().removeprefix("error: ")}
    try:
        return norm(json.loads(p.stdout))
    except Exception:
        return {"__text__": p.stdout}


def COMMON(t):
    return [
        ("program_info", {}),
        ("program_info", {"detail": "summary"}),
        ("program_info", {"detail": "stats"}),
        ("functions", {"limit": 0}),
        ("functions", {"limit": 0, "count_only": True}),
        ("functions", {"filter": t["fn"][:3], "limit": 5}),
        ("gaps", {}),
        ("function", {"target": t["fn"]}),
        ("function", {"target": t["addr"]}),
        ("decompile", {"target": t["fn"], "timeout_secs": 0}),
        ("variables", {"target": t["fn2"]}),
        ("decompile_multi", {"targets": [t["fn"], t["fn2"]], "line_addrs": True}),
        ("disasm", {"target": t["fn"], "count": 12}),
        ("disasm", {"target": t["fn"], "count": 4, "context": 2}),
        ("strings", {"limit": 0}),
        ("strings", {"filter": t["str"], "limit": 0, "refs": True}),
        ("defined_data", {"limit": 0}),
        ("memory_map", {}),
        ("memory_read", {"address": t["addr"], "size": 32}),
        ("symbols", {"limit": 0}),
        ("types", {"limit": 50}),
        ("type_get", {"name": "int"}),
        ("type_get", {"name": "char *"}),
        ("tags", {}),
        ("comments", {"limit": 0}),
        ("patches", {}),
        ("classes", {"limit": 0}),
        ("xrefs_to", {"target": t["fn"]}),
        ("xrefs_from", {"target": t["fn2"]}),
        ("find_string", {"pattern": t["str"]}),
        ("find_bytes", {"patterns": [{"value": t["bytes"], "mask": "ff" * (len(t["bytes"]) // 2)}]}),
        ("functions", {"filter": t["fn"][:4], "limit": 0}),
        ("find_calls", {"target": t["callee"]}),
        ("find_constant", {"values": [{"value": t["const"]}], "size": 4, "limit": 50, "refs": True}),
        ("find_instruction", {"pattern": t["insn"], "limit": 50}),
        ("find_crypto", {}),
        ("graph_calls", {}),
        ("graph_callers", {"target": t["fn"], "depth": 2}),
        ("graph_callees", {"target": t["fn2"], "depth": 2}),
    ]


PROGS = [
    (
        "x86",
        "corpus_O0",
        dict(
            fn="qa_crc32",
            fn2="main",
            addr="0x101159",
            str="gd-qa-marker",
            bytes="637c777b",
            callee="qa_add",
            const="0xEDB88320",
            insn="IMUL",
        ),
    ),
    (
        "x86",
        "ls",
        dict(
            fn="main",
            fn2="main",
            addr="0x104000",
            str="color",
            bytes="4889e5",
            callee="getenv",
            const="0x7fffffff",
            insn="SYSCALL",
        ),
    ),
    (
        "lib",
        "libz_so",
        dict(
            fn="crc32",
            fn2="inflate",
            addr="0x102000",
            str="deflate",
            bytes="ffff",
            callee="memcpy",
            const="0xEDB88320",
            insn="XOR",
        ),
    ),
    (
        "cross",
        "aarch64",
        dict(
            fn="qa_crc32",
            fn2="main",
            addr="0x100000",
            str="gd-qa-marker",
            bytes="1f2003d5",
            callee="qa_add",
            const="0xEDB88320",
            insn="ldr",
        ),
    ),
    (
        "cross",
        "mips",
        dict(
            fn="qa_crc32",
            fn2="main",
            addr="0x10000",
            str="qa-marker",
            bytes="00000000",
            callee="qa_add",
            const="0xEDB88320",
            insn="lw",
        ),
    ),
    (
        "cross",
        "thumb",
        dict(
            fn="qa_crc32",
            fn2="main",
            addr="0x10000",
            str="gd-qa-marker",
            bytes="00bf",
            callee="qa_add",
            const="0xEDB88320",
            insn="push",
        ),
    ),
]
os.makedirs(OUT, exist_ok=True)
n = 0
for proj, prog, t in PROGS:
    d = os.path.join(OUT, prog)
    os.makedirs(d, exist_ok=True)
    seen = {}
    for cmd, args in COMMON(t):
        k = seen.get(cmd, 0)
        seen[cmd] = k + 1
        res = raw(proj, prog, cmd, args)
        with open(os.path.join(d, f"{cmd}.{k}.json"), "w") as f:
            json.dump({"args": args, "result": res}, f, indent=1, sort_keys=True)
        n += 1
help_ = raw("x86", "corpus_O0", "help", {})
with open(os.path.join(OUT, "help.json"), "w") as f:
    json.dump(help_, f, indent=1, sort_keys=True)
print(f"{n} snapshots in {OUT}")
