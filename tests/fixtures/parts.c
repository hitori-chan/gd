/* gd e2e fixture: what the unwind tables say of a function's inside
 * (bridge/recover: Unwind, NoReturn):
 *
 * - cases of `pick` make room for a call's arguments after a jump, as a
 *   function does at its start: they are parts of `pick`;
 * - `traps` ends in a trap, not in the call of `note` before it, which
 *   returns: nothing else calls `note`;
 * - `finish` has a jump from the end of `one` alone, and no symbol once
 *   stripped;
 * - `quits` ends in a call of `complain`, which returns to `warns`, where
 *   the `if` it is in goes on, with a jump to it;
 * - `gone` never returns: `stops` ends in a call of it, in `holds` one comes
 *   right before what the unwinder alone goes to, and `over` jumps over one
 *   to code that needs what a call would have changed;
 * - every entry of `same`'s table leads to one place (OpenTables);
 * - `hop` is a jump to the function right behind it (Splits).
 *
 * Built with:
 *   gcc -O2 -fPIC -fno-plt -fcf-protection=none -fno-align-jumps
 *     -fno-align-labels -fexceptions -fno-reorder-blocks-and-partition
 *     -shared -nostdlib -s -o parts.so parts.c */
#define KEPT __attribute__((noipa))
extern long wide(long, long, long, long, long, long, long);
extern long two(long, long);
extern void note(long);
extern void complain(int fatal);
extern void gone(long);

KEPT long pick(unsigned k, long x) {
  switch (k) {
  case 0: return two(x, 1) + 1;
  case 1: return wide(x, 1, 2, 3, 4, 5, 6) + 2;
  case 2: return two(x, 3) + 3;
  case 3: return wide(x, 7, 6, 5, 4, 3, 2) + 4;
  case 4: return two(x, 5) + 5;
  case 5: return wide(x, x, 6, 5, 4, 3, x) + 6;
  case 6: return two(x, 7) + 7;
  }
  __builtin_unreachable();
}

KEPT long traps(long x) {
  note(x);
  __builtin_trap();
}

static KEPT long finish(long *p, long x) { return p[0] > x ? p[1] * x + 3 : p[2] ^ x; }
KEPT long one(long *p, long x) { return finish(p + 4, two(x, 9) - 1); }

KEPT long quits(long x) {
  if (x < 9) return two(x, 11);
  complain(1);
  __builtin_unreachable();
}
KEPT long warns(long x) {
  if (__builtin_expect(x & 1, 1)) complain(0);
  return two(x, 13);
}

KEPT long stops(long x) {
  if (x < 6) return two(x, 15);
  gone(x);
  __builtin_unreachable();
}
static inline void let_go(long *held) { note(*held); }
KEPT long holds(long x) {
  __attribute__((cleanup(let_go))) long held = x;
  if (__builtin_expect(two(x, 17) > 2, 0)) {
    gone(x + 1);
    __builtin_unreachable();
  }
  return two(x, 19);
}
KEPT long over(long x, long y, long z) {
  if (__builtin_expect(x > y, 1)) {
    gone(x + 2);
    __builtin_unreachable();
  }
  return y * z;
}

__asm__(".pushsection .text.z, \"ax\"\n .globl same\n .type same, @function\n same:\n .cfi_startproc\n"
        " mov %edi, %eax\n lea 2f(%rip), %rdx\n movslq (%rdx,%rax,4), %rax\n add %rdx, %rax\n jmp *%rax\n"
        " 1: lea 5(%rsi), %rax\n ret\n .cfi_endproc\n .size same, .-same\n"
        " .globl hop\n .type hop, @function\n hop:\n .cfi_startproc\n jmp 3f\n .cfi_endproc\n .size hop, .-hop\n"
        " 3: .cfi_startproc\n lea 7(%rdi), %rax\n ret\n .cfi_endproc\n .popsection\n"
        " .pushsection .rodata, \"a\"\n .p2align 2\n 2: .long 1b - 2b, 1b - 2b, 1b - 2b\n .popsection");
