/* gd e2e fixture: one source for targets whose code Ghidra's loaders and
 * analysis leave part of undone, for the passes in bridge/recover:
 *
 * - ports_x86.so: `pick` starts with 32-bit x86's `call next; pop eax`,
 *   which Ghidra cuts in two;
 * - ports_arm.so: `hook` is reached by a relocated pointer alone, `first`
 *   and `second` are taken into `via`, which jumps to them;
 * - ports_rv64.so: a stub's jump links t1, so Ghidra gives it no name;
 * - ports_x86.o: GOT-relative relocations, which its loader can't apply;
 * - ports.obj: relocations against sections, for which its loader has no
 *   symbol; the switch's table is one;
 * - ports_la64.o: a branch relocation its loader doesn't know.
 * `lonely` has no reference in any of them, and no symbol once stripped.
 * `past` reads `table` at an offset from the address its GOT slot holds:
 * Ghidra has a reference to the slot alone.
 *
 * Built with, for each of i686-linux-gnu, armv7-linux-gnueabihf (-marm) and
 * riscv64-linux-gnu:
 *   clang --target=T -O2 -fPIC -shared -nostdlib -fuse-ld=lld -s
 *     -Wl,-z,max-page-size=4096 -o ports_ARCH.so ports.c
 * and
 *   clang --target=i686-linux-gnu -O2 -fPIC -c -o ports_x86.o ports.c
 *   clang --target=x86_64-pc-windows-msvc -O2
 *     -mno-incremental-linker-compatible -c -o ports.obj ports.c
 *   clang --target=loongarch64-linux-gnu -O2 -c -o ports_la64.o ports.c */
#ifdef _WIN32
#define HIDDEN
#else
#define HIDDEN __attribute__((visibility("hidden")))
#endif
#define KEPT __attribute__((noinline, used))
typedef int (*op)(int);
extern int elsewhere(int, ...);

int table[4] = {0x11223344, 20, 30, 40};
KEPT int pick(int i) { return table[i & 3]; }

static KEPT int first(int x) { return elsewhere(x, 1); }
static KEPT int second(int x) { return elsewhere(x, 2); }
static KEPT int hook(int x) { return elsewhere(x, 3) * 5; }
const op ops[] = {first, second};
op hooks[] = {hook};
KEPT int via(int i, int x) { return ops[i & 1](x); }

KEPT int nine(int a, int b, int c, int d, int e, int f, int g, int h, int i) {
  return elsewhere(a + b * 3 - c * 5 + d * 7 - e * 9 + f * 11 - g * 13 + h * 15 - i * 17);
}
KEPT int call_nine(int x) { return nine(x, 2, 3, 4, 5, 6, 7, 8, 0x99); }

KEPT int cases(int c) {
  switch (c) {
  case 10: return elsewhere(100);
  case 11: return elsewhere(111, 1);
  case 12: return elsewhere(122, 5);
  case 13: return elsewhere(133);
  case 14: return elsewhere(144, 2);
  case 15: return elsewhere(155);
  case 16: return elsewhere(166, 3);
  default: return elsewhere(-1);
  }
}

KEPT int past(int i) { return table[(i & 1) + 2]; }

HIDDEN KEPT int lonely(int *p) {
  int n = 0;
  while (*p) n += *p++;
  return n;
}
