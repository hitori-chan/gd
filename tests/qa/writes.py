import json
import os
import subprocess

from harness import Q, check, gd, insns, jl, summary
from truth import SIZES, file_offset, hx, insn_addr, insn_len, sym

IMUL = insn_addr("qa_mul", "imul")
IMUL_LEN = insn_len(IMUL)

P = ["-d", "x86:mut"]
X86 = os.path.join(Q, "x86")
# A fresh copy of the corpus for every run (writes persist): the alias mut
# for the same file, imported again.
check(
    "open --fresh (mutation target)",
    ["open", "../bin/corpus_O0", "--name", "mut", "--fresh"],
    cwd=X86,
    pred=lambda o, e: json.loads(o)["analyzed"] is True or o,
)
W = os.path.join(Q, "work")
os.makedirs(W, exist_ok=True)


def j(o):
    return json.loads(o)


# ── a named, typed table + leaf dump (values from the source) ──
K = [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5]
check("sym rename (a symbol)", ["sym", "rename", "sha256_k", "qa_k_table", *P])
check(
    "  addr",
    ["addr", "qa_k_table", *P, "-o", "json"],
    pred=lambda o, e: j(o)[0]["address"].endswith(hx(sym("sha256_k"))) or o,
)
check("type apply uint[8]", ["type", "apply", "qa_k_table", "uint[8]", *P])
check(
    "  mem data --expand",
    ["mem", "data", "--start", "qa_k_table", "--end", "qa_k_table+0x1f", "--expand", *P],
    pred=lambda o, e: [int(r["value"].rstrip("h"), 16) for r in jl(o)] == K and jl(o)[3]["path"].endswith("[3]") or o,
)
check(
    "  expand from the middle",
    ["mem", "data", "--start", "qa_k_table+0x10", "--end", "qa_k_table+0x1f", "--expand", *P],
    pred=lambda o, e: len(jl(o)) == 4 or o,
)

# ── function edits (verify through decompile) ──
check("type apply (prototype)", ["type", "apply", "qa_add", "int qa_add(int a, int b)", *P])
check(
    "  decompile reflects signature",
    ["dec", "qa_add", *P],
    pred=lambda o, e: "int qa_add(int a,int b)" in o and ("a + b" in o or "b + a" in o) and "WARNING" not in o or o,
)
check("type apply (return type)", ["type", "apply", "qa_mul", "long qa_mul(int a, int b)", *P])
check("  decompile reflects return type", ["dec", "qa_mul", *P], pred=lambda o, e: "long qa_mul(" in o or o[:200])
check("lvar retype", ["lvar", "retype", "qa_crc32", "local_14", "uint", *P])
check("  decompile reflects var type", ["dec", "qa_crc32", *P], pred=lambda o, e: "uint local_14" in o or o[:300])
check("lvar rename", ["lvar", "rename", "qa_crc32", "local_14", "crc", *P])
check(
    "  lvar ls",
    ["lvar", "ls", "qa_crc32", *P],
    pred=lambda o, e: any(r["name"] == "crc" and r["type"] == "uint" for r in jl(o)) or o,
)
check("sym rename (a function)", ["sym", "rename", "qa_dist2", "qa_distance_sq", *P])
check(
    "  renamed visible",
    ["fn", "get", hex(sym("qa_dist2")), *P, "-o", "json"],
    pred=lambda o, e: j(o)["name"] == "qa_distance_sq" or o,
)
check(
    "rename fuzzy refused",
    ["sym", "rename", "qa_distance_s", "nope", *P],
    expect_code=1,
    pred=lambda o, e: "did you mean" in e or e,
)
check("rename back", ["sym", "rename", "qa_distance_sq", "qa_dist2", *P])
check("delete fuzzy refused", ["fn", "rm", "qa_app", *P], expect_code=1, pred=lambda o, e: "did you mean" in e or e)
check("fn rm", ["fn", "rm", "qa_apply", *P])
check("  gone", ["fn", "get", hex(sym("qa_apply")), *P], expect_code=1)
check("fn create", ["fn", "create", hex(sym("qa_apply")), *P])
check(
    "  back with flow-derived body",
    ["fn", "get", hex(sym("qa_apply")), *P, "-o", "json"],
    pred=lambda o, e: j(o)["address"].endswith(hx(sym("qa_apply"))) and j(o)["size"] == SIZES["qa_apply"] or o,
)
check("  create where one exists refused", ["fn", "create", hex(sym("qa_apply")), *P], expect_code=1)

# ── undo ──
check("undo --list", ["undo", "--list", *P], pred=lambda o, e: len(jl(o)) >= 3 or o)
check("undo (the fn create)", ["undo", *P])
check("  undone", ["fn", "get", hex(sym("qa_apply")), *P], expect_code=1)
check("undo --redo", ["undo", "--redo", *P])
check(
    "  redone",
    ["fn", "get", hex(sym("qa_apply")), *P, "-o", "json"],
    pred=lambda o, e: j(o)["size"] == SIZES["qa_apply"] or o,
)

# ── symbols ──
check("sym rename", ["sym", "rename", "qa_k_table", "qa_sha256_k", *P])
check(
    "  sym ls", ["sym", "ls", "qa_sha256_k", *P], pred=lambda o, e: [r["name"] for r in jl(o)] == ["qa_sha256_k"] or o
)
check("sym rm", ["sym", "rm", "qa_sha256_k", *P])
check("  deleted", ["addr", "qa_sha256_k", *P], expect_code=1)
check("sym rename (names an address)", ["sym", "rename", hex(sym("sha256_k")), "qa_sha_k", *P])
check(
    "  addr",
    ["addr", "qa_sha_k", *P, "-o", "json"],
    pred=lambda o, e: j(o)[0]["address"].endswith(hx(sym("sha256_k"))) or o,
)

# ── types ──
check("type create struct", ["type", "create", "struct qa_point { int x; int y; char *label; };", *P])
check("  type get struct", ["type", "get", "qa_point", *P, "-o", "json"], pred=lambda o, e: j(o).get("size") == 16 or o)
check("type field (a member at an offset)", ["type", "field", "qa_point", "0x10", "z", "int", *P])
check("  size grew", ["type", "get", "qa_point", *P, "-o", "json"], pred=lambda o, e: j(o).get("size") > 16 or o)
check("  type get: C", ["type", "get", "qa_point", *P, "-o", "compact"], pred=lambda o, e: "int z; // 0x10" in o or o)
check("type field --rm", ["type", "field", "qa_point", "0x10", "--rm", *P])
check("  member gone", ["type", "get", "qa_point", *P, "-o", "compact"], pred=lambda o, e: " z;" not in o or o)
check("type create enum", ["type", "create", "enum qa_color { RED = 0, GREEN = 1, BLUE = 2 };", *P])
check(
    "  enum get",
    ["type", "get", "qa_color", *P, "-o", "json"],
    pred=lambda o, e: j(o)["kind"] == "enum" and j(o)["values"] == {"RED": 0, "GREEN": 1, "BLUE": 2} or o,
)
check("type create typedef", ["type", "create", "typedef uint qa_u32;", *P])
check("type apply array", ["type", "apply", hex(sym("sha256_k")), "uint[8]", *P])
check(
    "  applied",
    ["mem", "data", *P, "--start", hex(sym("sha256_k")), "--end", hex(sym("sha256_k")), "-o", "json"],
    pred=lambda o, e: "uint[8]" in o or o,
)
check("type apply struct ptr param", ["type", "apply", "qa_dist2", "int qa_dist2(qa_point *p)", *P])
check("  decompile uses struct fields", ["dec", "qa_dist2", *P], pred=lambda o, e: "p->x" in o and "p->y" in o or o)
check("type rm", ["type", "rm", "qa_u32", *P])
check("  gone", ["type", "get", "qa_u32", *P], expect_code=1)

# ── tags & comments ──
check("tag add", ["tag", "add", "qa_crc32", "qa-crypto", "qa-hot", *P])
check(
    "  fn ls -f tags",
    ["fn", "ls", "-f", "tags = qa-crypto", *P],
    pred=lambda o, e: [r["name"] for r in jl(o)] == ["qa_crc32"] or o,
)
check("  tag ls TAG", ["tag", "ls", "qa-crypto", *P], pred=lambda o, e: "qa_crc32" in o or o)
check("tag rm (one)", ["tag", "rm", "qa_crc32", "qa-hot", *P])
check("  still tagged", ["fn", "ls", "-f", "!tags AND name=qa_crc32", *P], pred=lambda o, e: o.strip() == "" or o)
check("tag rm (all)", ["tag", "rm", "qa_crc32", *P])
check("  untagged", ["fn", "ls", "-f", "!tags AND name=qa_crc32", *P], pred=lambda o, e: len(jl(o)) == 1 or o)
KINDS = ["line", "dec", "post", "func"]
for kind in KINDS:
    check(f"cmt set {kind}", ["cmt", "set", "qa_mix", f"qa {kind} note", "--kind", kind, *P])
check(
    "  cmt ls: every kind",
    ["cmt", "ls", "-f", "function=qa_mix", *P],
    pred=lambda o, e: {(r["kind"], r["text"]) for r in jl(o)} >= {(k, f"qa {k} note") for k in KINDS} or o,
)
check("  cmt ls PATTERN", ["cmt", "ls", "qa line", *P], pred=lambda o, e: len(jl(o)) == 1 or o)
check("  decompile shows the func comment", ["dec", "qa_mix", *P], pred=lambda o, e: "qa func note" in o or o[:200])
check("cmt rm --kind", ["cmt", "rm", "qa_mix", "--kind", "post", *P])
check(
    "  that kind gone",
    ["cmt", "ls", "-f", "function=qa_mix", *P],
    pred=lambda o, e: {r["kind"] for r in jl(o)} == {"line", "dec", "func"} or o,
)
check("cmt rm", ["cmt", "rm", "qa_mix", *P])
check("  comments gone", ["cmt", "ls", "-f", "function=qa_mix", *P], pred=lambda o, e: o.strip() == "" or o)

# ── patching + export (behavioral) ──
_, orig_counter, _, _ = gd("mem", "read", hex(sym("qa_counter")), "4", *P, "-o", "json")
check("patch bytes qa_counter=100 (data)", ["patch", "bytes", hex(sym("qa_counter")), "64000000", *P])
check(
    "  mem read",
    ["mem", "read", hex(sym("qa_counter")), "4", *P, "-o", "json"],
    pred=lambda o, e: j(o)["hex"].startswith("64000000") or o,
)
check("patch nop IMUL in qa_mul", ["patch", "nop", hex(IMUL), *P])
check(
    "  disasm shows NOPs at the patch",
    ["dis", hex(IMUL), *P, "-n", "5"],
    pred=lambda o, e: insns(o)[0].startswith(hx(IMUL)) and o.count("NOP") == IMUL_LEN and "POP" in o or o,
)
check("  decompile sees the NOPs", ["dec", "qa_mul", *P], pred=lambda o, e: "*" not in o.split("{", 1)[1] or o)
check(
    "  data patch keeps type",
    ["mem", "data", *P, "--start", hex(sym("qa_counter")), "--end", hex(sym("qa_counter")), "-o", "json"],
    pred=lambda o, e: '"qa_counter"' in o and "undefined4" in o or o,
)
check(
    "patch bytes over code re-disassembles",
    ["patch", "bytes", hex(sym("qa_add")), "f30f1efa", *P],
)
check("  shows ENDBR64", ["dis", hex(sym("qa_add")), *P, "-n", "2"], pred=lambda o, e: "ENDBR64" in o or o)
check("  restore qa_add prologue", ["patch", "bytes", hex(sym("qa_add")), "554889e5", *P])
check("  prologue back", ["dis", "qa_add", *P, "-n", "2"], pred=lambda o, e: "PUSH" in o and "MOV" in o or o)
check(
    "patch ls",
    ["patch", "ls", *P],
    pred=lambda o, e: {int(sym("qa_counter")), IMUL} <= {int(r["address"], 16) for r in jl(o)} or o,
)
check("save", ["save", *P])
out_bin = os.path.join(W, "corpus_patched")
check("patch export", ["patch", "export", out_bin, "--force", *P], pred=lambda o, e: j(o)["patches"] >= 2 or o)


def run_patched(o, e):
    os.chmod(out_bin, 0o755)
    r = subprocess.run([out_bin], capture_output=True, text=True)
    # counter=100, qa_mul returns a: add(1,21)=22; mul→22; apply(add,22,100)=122; 22+122=144
    return r.stdout.split()[1] == "144" or r.stdout


check("  patched binary runs with new behavior", ["info", "--fields", "program", *P], pred=run_patched)


def diff_bytes(o, e):
    a = open(os.path.join(Q, "bin/corpus_O0"), "rb").read()
    b = open(out_bin, "rb").read()
    diffs = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
    imul_off = file_offset(IMUL)
    want = {file_offset(sym("qa_counter"))} | set(range(imul_off, imul_off + IMUL_LEN))
    return (
        len(a) == len(b) and set(diffs) == want
    ) or f"len {len(a)} vs {len(b)}, diffs at {[hex(d) for d in diffs][:12]}"


check("  export differs only in patched bytes", ["info", "--fields", "program", *P], pred=diff_bytes)
check(
    "patch rm (reverts a range)",
    ["patch", "rm", hex(sym("qa_counter")), *P],
    pred=lambda o, e: j(o)["reverted"] >= 1 or o,
)
check(
    "  original bytes back",
    ["mem", "read", hex(sym("qa_counter")), "4", *P, "-o", "json"],
    pred=lambda o, e: j(o)["hex"] == json.loads(orig_counter)["hex"] or o,
)
# The C of every function, a file each.
cdir = os.path.join(W, "c") + "/"
_, ids, _, _ = gd("fn", "ls", "qa_", "-o", "ids", *P)
check(
    "dec - --out DIR/",
    ["dec", "-", "--out", cdir, *P],
    inp=ids,
    pred=lambda o, e: "qa_crc32" in open(os.path.join(cdir, "qa_crc32.c")).read() or o,
)

# ── batch errors, diff ──
check(
    "batch bad line stops",
    ["batch", *P],
    inp="fn ls -f name=qa_add\nnot-a-command\nfn ls -f name=qa_fib\n",
    expect_code=1,
    pred=lambda o, e: "qa_fib" not in o and "error: line 2: " in e and "tip: --keep-going" in e or o + e,
)
check(
    "batch --keep-going",
    ["batch", "--keep-going", *P],
    inp="not-a-command\nfn ls -f name=qa_fib\n",
    expect_code=1,
    pred=lambda o, e: "qa_fib" in o and "1 of 2 commands failed: line 1" in e or o + e,
)
check("raw bad json", ["raw", "functions", "{bad", *P], expect_code=2)
check(
    "diff prog (-O0 against -O2, stripped)",
    ["diff", "prog", "--vs", "x86:corpus_O2s", *P],
    pred=lambda o, e: any(r.get("step") for r in jl(o)) and " matched (" in e or o[:300] + e[-300:],
)
summary()
