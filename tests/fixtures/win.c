/* gd e2e fixture: what a Windows program's own tables and padding say of its
 * functions (bridge/recover: Unwind, NoReturn, Fill):
 *
 * - `lone` has no entry in the table, as it calls nothing, and no reference;
 * - `finish` has none either: `one` and `two` end with a jump to it, and it
 *   lies right behind `one`;
 * - so do `first`, `both` and `second`, all without one;
 * - `slot` is called by a word of `ops` that `by_slot` jumps to;
 * - `fails` and `stops` end in a call of `die`, an import that never returns;
 * - `over` ends with a jump to `stops` and `quit` with one to `die`;
 * - `traps` ends in a trap after a call of `note`, which does return;
 * - `logs` has a breakpoint after its call of `trace`, and goes on;
 * - ARM64: `split` has a part behind `apart`, which its entry says is one,
 *   and the linker's jump to that, as for a part too far for a branch;
 *   right behind it is the part of `other`, which jumps only past its start,
 *   and there by such a jump back that the table doesn't have; `guard` ends
 *   in a call of `quits`, which has a `ret` behind its `__fastfail`; `early`
 *   has an entry, of a part, only from where it sets up its frame, and none
 *   for its part `early_cold`; `hops` has a `ret` behind its jump; and
 *   `far` is the linker's too, for a call: a function;
 * - x64: `swaps` starts with a jump to its loop's condition, `hops` is a jump
 *   alone, and `waits` is a function by its entry, though only a jump on a
 *   condition leads there, as to a part; `cuts` and its part `cuts_cold`
 *   have no entry.
 *
 * Built with, for T of i686, x86_64 and aarch64 (M: i386, i386:x86-64,
 * arm64), with `die`, `use`, `note` and `trace` as the exports of `other.dll` in o.def:
 *   clang --target=$T-pc-windows-msvc -O2 -ffunction-sections -funwind-tables
 *     -c win.c
 *   llvm-dlltool -m $M -d o.def -l o.lib
 *   lld-link /dll /noentry /nodefaultlib /noimplib /opt:noref /Brepro
 *     /out:win_$T.dll win.o o.lib
 * and win_aligned.dll for aarch64 with -falign-functions=8, Microsoft's way. */
typedef unsigned u32;
#define N __attribute__((noinline))
#define IMPORT extern __declspec(dllimport)
#define API __declspec(dllexport)
IMPORT __attribute__((noreturn)) void die(const char *);
IMPORT u32 use(u32);
IMPORT void note(u32);
IMPORT void trace(u32);

N u32 lone(u32 x) { return x * 0x1f + 0x77; }

API N u32 fails(u32 n) {
  if (n < 10) return use(n);
  die("too many");
}
API N void stops(void) { die("at once"); }
API N u32 traps(u32 x) {
  if (x & 1) return use(x);
  note(x);
  __builtin_trap();
}
API N u32 notes(u32 x) {
  note(x);
  return use(x) + 1;
}

N u32 finish(u32 *p, u32 x);
API N u32 one(u32 *p, u32 x) { return finish(p, use(x) + 1); }
N u32 finish(u32 *p, u32 x) { return p[0] > x ? p[1] * x + 3 : p[2] ^ x; }
API N u32 two(u32 *p, u32 x) { return finish(p + 4, use(x + 2) - 1); }

N u32 both(u32 *p, u32 x);
API N u32 first(u32 *p) { return both(p + 1, 7); }
N u32 both(u32 *p, u32 x) {
  while (x-- && *p) p += *p;
  return p[1];
}
API N u32 second(u32 *p) { return both(p + 2, 9); }

struct ops {
  u32 (*f[2])(u32 *, u32);
};
static u32 by_slot(u32 *p, u32 x);
static u32 slot(u32 *p, u32 x) { return p[x] ^ 0x33; }
struct ops ops = {{by_slot, slot}}, *now = &ops;
static u32 by_slot(u32 *p, u32 x) { return now->f[1](p + 3, x + 1); }

__attribute__((section(".text$z"))) N u32 logs(u32 x) {
  if (x > 3) {
    trace(x);
    __debugbreak();
  }
  return use(x) + 2;
}

#ifdef __aarch64__
__asm__(
    ".section .text$split,\"xr\"\n.globl split\n.p2align 2\n"
    "split: stp x19, x30, [sp, #-16]!\n  mov w19, w0\n  bl two\n"
    "  tbz w0, #0, island\n  add w0, w0, w19\n  ldp x19, x30, [sp], #16\n  ret\nsplit_end:\n"
    "island: adrp x16, part\n  add x16, x16, :lo12:part\n  br x16\n"
    "other: stp x19, x30, [sp, #-16]!\n  mov w19, w0\n  bl two\n"
    "  tbz w0, #1, island2\n  add w0, w0, w19\n"
    "back: ldp x19, x30, [sp], #16\n  ret\nother_end:\n"
    "island2: adrp x16, part2_in\n  add x16, x16, :lo12:part2_in\n  br x16\n"
    ".p2align 3, 0\nearly: ldr w8, [x0, #8]\n  cbz w8, early_cold\n  tbnz w8, #14, early_in\n"
    "early_out: mov w0, #0\n  ret\n"
    "early_in: stp x19, x30, [sp, #-16]!\n  bl notes\n  ldp x19, x30, [sp], #16\n  b early_out\nearly_end:\n"
    ".p2align 3, 0\nhops: b two\n  ret\n"
    ".p2align 3, 0\nover: mov w0, #1\n  b stops\n"
    ".p2align 3, 0\nquit: add x0, x0, #1\n  adrp x8, __imp_die\n"
    "  ldr x8, [x8, :lo12:__imp_die]\n  br x8\n"
    ".p2align 3, 0\napart: eor w0, w0, #3\n  ret\n"
    "guard: stp x19, x30, [sp, #-16]!\n  mov w19, w0\n  bl far\n"
    "  cbz w0, 1f\n  ldp x19, x30, [sp], #16\n  ret\n1: bl quits\nguard_end:\n"
    "quits: mov w0, #2\n  brk #0xf003\n  ret\n"
    "part: mov w0, w19\n  bl notes\n  add w0, w0, #7\n  ldp x19, x30, [sp], #16\n  ret\npart_end:\n"
    "part2: mov w0, #9\n  b back\n"
    "part2_in: mov w0, w19\n  bl notes\n  cbz w0, island3\n  b part2\npart2_end:\n"
    "island3: adrp x16, back\n  add x16, x16, :lo12:back\n  br x16\n"
    "far: adrp x16, two\n  add x16, x16, :lo12:two\n  br x16\n"
    ".p2align 3, 0\nearly_cold: str w8, [x0, #12]\n  b early_out\n"
    // Lengths in instructions, a word of codes: `save_r19r20_x`'s like.
    ".section .xdata,\"dr\"\n.p2align 2\n"
    "split_x: .long (split_end - split) / 4 | 1 << 21 | 1 << 27\n  .byte 0xd4, 0x01, 0xe4, 0xe4\n"
    "other_x: .long (other_end - other) / 4 | 1 << 21 | 1 << 27\n  .byte 0xd4, 0x01, 0xe4, 0xe4\n"
    "guard_x: .long (guard_end - guard) / 4 | 1 << 21 | 1 << 27\n  .byte 0xd4, 0x01, 0xe4, 0xe4\n"
    "early_x: .long (early_end - early_in) / 4 | 1 << 21 | 1 << 27\n  .byte 0xe5, 0xd4, 0x01, 0xe4\n"
    "part_x: .long (part_end - part) / 4 | 1 << 21 | 1 << 27\n  .byte 0xe5, 0xd4, 0x01, 0xe4\n"
    "part2_x: .long (part2_end - part2) / 4 | 1 << 21 | 1 << 27\n  .byte 0xe5, 0xd4, 0x01, 0xe4\n"
    ".section .pdata,\"dr\"\n.p2align 2\n"
    "  .rva split\n  .rva split_x\n  .rva island\n  .rva part_r + 3\n"
    "  .rva other\n  .rva other_x\n  .rva island2\n  .rva part2_r + 3\n"
    "  .rva early_in\n  .rva early_x\n  .rva guard\n  .rva guard_x\n"
    "part_r: .rva part\n  .rva part_x\n"
    "part2_r: .rva part2\n  .rva part2_x\n");
#elif defined(__x86_64__)
__asm__(
    ".section .text$x,\"xr\"\n.p2align 4, 0xcc\n"
    "swaps: mov 8(%rcx), %rdx\n  sar %rdx\n  jmp 2f\n"
    "1: mov (%rcx,%rdx,8), %rax\n  xchg %rax, (%r8,%rdx,8)\n  mov %rax, (%rcx,%rdx,8)\n  dec %rdx\n"
    "2: test %rdx, %rdx\n  jg 1b\n  ret\n.p2align 4, 0xcc\n"
    "hops: jmp two\n.p2align 4, 0xcc\n"
    "over: mov $1, %ecx\n  jmp stops\n.p2align 4, 0xcc\n"
    "quit: inc %rcx\n  jmp *__imp_die(%rip)\n.p2align 4, 0xcc\n"
    "asks: test %ecx, %ecx\n  je waits\n  lea 1(%rcx), %eax\n  ret\n.p2align 4, 0xcc\n"
    "cuts: test %ecx, %ecx\n  jne cuts_cold\n  lea 2(%rcx), %eax\n  ret\n.p2align 4, 0xcc\n"
    ".seh_proc waits\nwaits: sub $40, %rsp\n  .seh_stackalloc 40\n  .seh_endprologue\n"
    "  mov $5, %ecx\n  call notes\n  add $40, %rsp\n  ret\n.seh_endproc\n"
    "cuts_cold: mov (%rdx), %rax\n  jmp *%rax\n");
#endif
