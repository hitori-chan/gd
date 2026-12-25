"""Ground truth for corpus_O0, derived at runtime (no compiler-specific
addresses baked into the tests). Ghidra rebases PIE images to 0x100000."""

import os
import re
import subprocess

from harness import Q

BIN = os.path.join(Q, "bin", "corpus_O0")
BASE = 0x100000


def _run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


SYMS, SIZES = {}, {}
for line in _run("nm", "-S", BIN).splitlines():
    parts = line.split()
    if len(parts) == 4:
        addr, size, _, name = parts
        SYMS[name] = BASE + int(addr, 16)
        SIZES[name] = int(size, 16)


def sym(name):
    return SYMS[name]


def hx(v):
    """gd's bare-hex address form, e.g. 00101159."""
    return f"{v:08x}"


def file_offset(vaddr):
    """File offset of a (rebased) virtual address, via section headers."""
    v = vaddr - BASE
    for line in _run("readelf", "-SW", BIN).splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+\S+\s+(PROGBITS)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            addr, off, size = (int(x, 16) for x in m.groups()[1:])
            if addr <= v < addr + size:
                return off + (v - addr)
    raise KeyError(hex(vaddr))


def insn_addr(func, mnemonic):
    """Address of the first `mnemonic` instruction inside `func`."""
    lo = sym(func) - BASE
    hi = lo + SIZES[func]
    out = _run("objdump", "-d", "-M", "intel", f"--start-address={lo:#x}", f"--stop-address={hi:#x}", BIN)
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*(\S+)", line)
        if m and m.group(2) == mnemonic.lower():
            return BASE + int(m.group(1), 16)
    raise KeyError(f"{mnemonic} in {func}")


def insn_len(addr):
    out = _run("objdump", "-d", f"--start-address={addr - BASE:#x}", f"--stop-address={addr - BASE + 16:#x}", BIN)
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)", line)
        if m:
            return len(m.group(2).split())
    raise KeyError(hex(addr))
