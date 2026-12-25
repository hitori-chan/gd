"""gd QA harness: run the real `gd` binary against a corpus and check results.

Data (corpus, workspaces, projects, bridge state) lives in $QA_DIR (default:
<repo>/target/qa). Build the corpus first: tests/qa/build_corpus.sh. Each
project has a workspace directory ($QA_DIR/x86, …); the checks run in
$QA_DIR and name a program as PROJECT:ALIAS (`-d x86:corpus_O0`).
"""

import json
import os
import shlex
import subprocess
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
Q = os.environ.get("QA_DIR", os.path.join(REPO, "target", "qa"))
GD = os.environ.get("QA_BIN", os.path.join(REPO, "target", "release", "gd"))


def _install_dir():
    """The developer's effective Ghidra install, pinned for the isolated runs."""
    p = subprocess.run([GD, "cfg", "get", "install_dir"], capture_output=True, text=True, cwd=REPO)
    return {"GHIDRA_INSTALL_DIR": p.stdout.strip()} if p.returncode == 0 and p.stdout.strip() else {}


# Isolated: own XDG dirs (global file: $Q/xdg/gd/config.toml), own projects.
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("GD_", "GHIDRA_"))}
ENV.update(
    _install_dir(),
    XDG_STATE_HOME=os.path.join(Q, "state"),
    XDG_CONFIG_HOME=os.path.join(Q, "xdg"),
    XDG_CACHE_HOME=os.path.join(Q, "cache"),
    XDG_DATA_HOME=os.path.join(Q, "data"),
    GD_PROJECTS_DIR=os.path.join(Q, "projects"),
)
RESULTS = []


def gd(*args, inp=None, cwd=None):
    t = time.time()
    p = subprocess.run([GD, *args], capture_output=True, text=True, input=inp, timeout=600, env=ENV, cwd=cwd or Q)
    return p.returncode, p.stdout, p.stderr, int((time.time() - t) * 1000)


def check(name, args, expect_code=0, pred=None, inp=None, cwd=None):
    code, out, err, ms = gd(*args, inp=inp, cwd=cwd)
    ok = code == expect_code
    why = "" if ok else f"exit {code} != {expect_code}"
    if ok and pred is not None:
        try:
            r = pred(out, err)
            if r is not True:
                ok, why = False, (r if isinstance(r, str) else repr(r))[:160].replace("\n", " ⏎ ")
        except Exception as e:
            ok, why = False, f"predicate raised {type(e).__name__}: {e}"
    record(ok, name, ms, why or (out.strip().splitlines() or [""])[0][:110])
    if not ok:
        print("     args:", " ".join(shlex.quote(a) for a in args))
        if out.strip():
            print("     out:", out.strip()[:300].replace("\n", "\n          "))
        if err.strip():
            print("     err:", err.strip()[-600:].replace("\n", "\n          "))
    return code, out, err


def record(ok, name, ms, said):
    """A result: what was wrong, or what the command said."""
    RESULTS.append((ok, name, said))
    print(f"{'PASS' if ok else 'FAIL'} {ms:6d}ms {name:42s} {said}")


def jl(out):
    return [json.loads(row) for row in out.splitlines() if row.strip()]


def fn_of(row):
    """A row's function: `function`, else the name its `loc` starts with
    (rows leave `function` out when `loc` names it: `qa_crc32+0x1c`)."""
    if "function" in row:
        return row["function"]
    loc = row.get("loc") or ""
    return loc.rsplit("+0x", 1)[0] if loc else None


def insns(out):
    """The instruction lines of `dis` text (not its `name:` labels)."""
    return [line for line in out.splitlines() if line.strip() and not line.endswith(":")]


def summary():
    bad = [r for r in RESULTS if not r[0]]
    print(f"\n== {len(RESULTS) - len(bad)}/{len(RESULTS)} passed")
    for r in bad:
        print("  FAIL", r[1], "-", r[2])
    raise SystemExit(1 if bad else 0)
