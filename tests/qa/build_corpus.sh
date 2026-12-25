#!/usr/bin/env bash
# Build the QA corpus into $QA_DIR (default <repo>/target/qa) and open it in
# four isolated workspaces, one project each (x86, big, lib, cross: the
# project is named after its directory). Needs gcc, clang (cross targets,
# objects only — no linker), strip, and a working Ghidra (`gd doctor`).
# Takes ~5 minutes (bash analysis dominates).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
Q="${QA_DIR:-$repo/target/qa}"
gd="${QA_BIN:-$repo/target/release/gd}"
mkdir -p "$Q/bin" "$Q/state" "$Q/projects" "$Q/cache" "$Q/data"
# Pin the developer's effective Ghidra, then isolate everything else.
install="$("$gd" cfg get install_dir)"
unset "${!GHIDRA_@}"
export GHIDRA_INSTALL_DIR="$install" XDG_STATE_HOME="$Q/state" XDG_CONFIG_HOME="$Q/xdg" XDG_CACHE_HOME="$Q/cache" \
  XDG_DATA_HOME="$Q/data" GHIDRA_PROJECTS_DIR="$Q/projects"
mkdir -p "$Q/xdg/ghidra"

cd "$Q"
gcc -O0 -w -o bin/corpus_O0 "$here/corpus.c"
gcc -O2 -w -o bin/corpus_O2s "$here/corpus.c" && strip bin/corpus_O2s
for t in "aarch64-linux-gnu:aarch64.o" "armv7a-linux-gnueabihf -marm:arm.o" \
         "thumbv7a-linux-gnueabihf -mthumb:thumb.o" "mips-linux-gnu:mips.o" \
         "riscv64-linux-gnu:riscv64.o" "x86_64-pc-windows-msvc:coff_x64.obj"; do
  clang --target=${t%%:*} -O1 -w -ffreestanding -fno-builtin -c "$here/corpus.c" -o "bin/${t##*:}"
done
cp /bin/ls bin/ls; cp /usr/bin/bash bin/bash; cp "$(ls /usr/lib/libz.so.1 /usr/lib/x86_64-linux-gnu/libz.so.1 2>/dev/null | head -1)" bin/libz.so.1

# jsonl in a pipe: the checks parse rows (gd's own default there is compact).
printf 'format = "jsonl"\nlimit = 1000\n' > xdg/ghidra/ghidra.toml

# One workspace per project; aliases are the file stems (libz.so.1: libz_so).
# One project at a time, its bridge closed after: four analysing JVMs at
# once can run a 16 GB machine out of memory.
imp() {
  local proj=$1; shift; mkdir -p "$Q/$proj"
  for b in "$@"; do (cd "$Q/$proj" && "$gd" open "../bin/$b" -q >/dev/null); echo "opened $proj/$b"; done
  (cd "$Q/$proj" && "$gd" close -q >/dev/null)
}
imp x86 corpus_O0 corpus_O2s ls
imp big bash
imp lib libz.so.1
imp cross aarch64.o arm.o thumb.o mips.o riscv64.o coff_x64.obj
echo "corpus ready in $Q"
