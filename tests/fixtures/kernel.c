/* What Linux's tables alone say of its code: a warning traps and goes on,
 * BUG() doesn't; a `nop` is a jump while a static key is on, and a jump a
 * `nop` while it is off; a read that faults goes on elsewhere. No unwind
 * tables, as in the kernel: the symbols have each function's size, and that
 * of the part GCC moves away (`warned.cold`).
 * gcc -O2 -ffreestanding -fno-pic -mcmodel=kernel -mno-red-zone
 *   -fno-asynchronous-unwind-tables -fcf-protection=none -c kernel.c
 *   -o kernel_x86_64.o
 * the same with -DTERSE -o kernel_terse.o: one built without
 *   CONFIG_DEBUG_BUGVERBOSE, whose traps have no file and line
 * and with -DLINKED -pg -mfentry -mfunction-return=thunk-extern
 *   -mindirect-branch=thunk-extern -mindirect-branch-register -o l.o,
 *   ld -Ttext=0x10000 -z max-page-size=4096 -e start -o l l.o,
 *   objcopy -N __x86_return_thunk -N __x86_indirect_thunk_rax
 *   -N __x86_indirect_thunk_rsi l l2,
 *   objcopy --add-symbol __x86_return_thunk=.text:0x40,global --add-symbol
 *   __x86_indirect_thunk_rax=.text:0x60,global --add-symbol
 *   __x86_indirect_thunk_rsi=.text:0x80,global l2 kernel_linked:
 *   as distributions build it, those three after their other names
 * clang --target=aarch64-linux-gnu -O2 -ffreestanding -fno-pic
 *   -fno-asynchronous-unwind-tables -c kernel.c -o kernel_aarch64.o */
#define N __attribute__((noinline))

#ifdef LINKED
/* Every return is a jump to the first, and what does nothing only that; a
 * call through a register is one of the others. None says that it is a
 * function, and each has another name, which the symbols have first. */
#define THUNK(reg)                                                             \
    "\t.balign 32\n"                                                           \
    "\t.globl __pi___x86_indirect_thunk_" reg ", __x86_indirect_thunk_" reg "\n" \
    "__pi___x86_indirect_thunk_" reg ":\n__x86_indirect_thunk_" reg ":\n"      \
    "\tcall 1f\n\tint3\n1:\tmov %" reg ", (%rsp)\n\tjmp __x86_return_thunk\n"
__asm__("\t.text\n"
        "\t.globl __pi___x86_return_thunk, __x86_return_thunk\n"
        "__pi___x86_return_thunk:\n__x86_return_thunk:\n\tret\n\tint3\n"
        THUNK("rax") THUNK("rsi")
        "\t.balign 32\n"
        "\t.globl __fentry__\n\t.type __fentry__, @function\n"
        "__fentry__:\n\tjmp __x86_return_thunk\n"
        "\t.size __fentry__, . - __fentry__\n");
#endif
#define WARNING 1

#ifdef __x86_64__
#define TRAP "ud2"
#ifdef LINKED
#define RETURN "jmp __x86_return_thunk"
#else
#define RETURN "ret"
#endif
#define NOP ".byte 0x0f, 0x1f, 0x44, 0, 0"
#define JUMP "jmp"
#define FORMAT "\t.long cond - .\n" /* since 6.19 */
#define READ "movl (%0), %%eax"
#define USED "eax"
#else
#define TRAP "brk #0x800"
#define NOP "nop"
#define JUMP "b"
#define FORMAT ""
#define READ "ldr w9, [%0]"
#define USED "w9"
#endif

#ifdef TERSE
#define PLACED(n) "\t.short %c" #n ", 0\n"
#else
#define PLACED(n) "\t.long name - .\n\t.short 77, %c" #n "\n"
#endif
#define PLACE PLACED(0)

#define BY(trap, flags)                                                        \
    __asm__ volatile("1:\t" trap "\n"                                         \
                     "\t.pushsection __bug_table, \"aw\"\n"                    \
                     "2:\t.long 1b - .\n" FORMAT PLACE                         \
                     "\t.popsection" : : "i"(flags))
#define TRAPS(flags) BY(TRAP, flags)
#define KEY(op, key, l)                                                      \
    __asm__ goto("1:\t" op "\n"                                               \
                 "\t.pushsection __jump_table, \"aw\"\n"                       \
                 "\t.balign 8\n"                                               \
                 "\t.long 1b - ., %l[" #l "] - .\n"                             \
                 "\t.quad " #key " - .\n"                                       \
                 "\t.popsection" : : : : l)

const char name[] = "kernel.c", cond[] = "p->a > p->b";
long key_off, key_on;
int slow(int), fast(int), failed(int), after(int, int);
__attribute__((cold)) int told(const char *);

/* both registers live on over the warning */
N int warned(int a, int b) {
    if (__builtin_expect(a > b, 0)) {
        told(name);
        TRAPS(WARNING);
    }
    if (__builtin_expect(a == 7, 0)) TRAPS(WARNING);
    return after(a, b) + 1;
}

N int bug(int a) {
    if (a < 0) {
        TRAPS(0);
        __builtin_unreachable();
    }
    return fast(a) - 2;
}

N int keyed(int a) {
    KEY(NOP, key_off, on);
    return fast(a) + 3;
on:
    return slow(a) + 4;
}

N int unkeyed(int a) {
    KEY(JUMP " %l[off]", key_on, off);
    return slow(a) * 5;
off:
    return fast(a) * 6;
}

N int reads(int *p) {
    __asm__ goto("1:\t" READ "\n"
                 "\t.pushsection __ex_table, \"a\"\n"
                 "\t.long 1b - ., %l[fault] - ., 3\n"
                 "\t.popsection" : : "r"(p) : USED : fault);
    return 0;
fault:
    return failed(8);
}

/* the trap comes first */
N int only(void) {
    TRAPS(WARNING);
    return -5;
}

#ifdef __x86_64__
/* since 6.19 a warning with a message is a call of a trap that returns */
__asm__("\t.text\n"
        "\t.globl __WARN_trap\n\t.type __WARN_trap, @function\n"
        "__WARN_trap:\n\tud1 (%edx), %rdi\n\t" RETURN "\n"
        "\t.size __WARN_trap, . - __WARN_trap\n"
        "\t.globl __SCT__WARN_trap\n\t.type __SCT__WARN_trap, @function\n"
        "__SCT__WARN_trap:\n\tjmp __WARN_trap\n"
        "\t.size __SCT__WARN_trap, . - __SCT__WARN_trap\n");

N int spoken(int a) {
    if (__builtin_expect(a > 9, 0)) {
        BY("call __SCT__WARN_trap", WARNING);
        return a * 7;
    }
    return a + 13;
}

/* one with arguments: its message is behind the first of them, and the
 * table has the place that one is made at, before the call. The others but
 * the last are where the caller put them. */
void __SCT__WARN_trap(const void *bug, long size, const char *of, long room, int line);
const char lost[] = "%ld bytes of %-8s, 100%% of %#lx at %d";
N long counted(long a, long size, const char *of, long room) {
    if (__builtin_expect(size > room, 0)) {
        const void *bug;
        int line;
        __asm__("lea 2f(%%rip), %0\n1:\tmov $77, %1\n"
                "\t.pushsection __bug_table, \"aw\"\n"
                "2:\t.long 1b - .\n\t.long lost - .\n" PLACED(2)
                "\t.popsection" : "=r"(bug), "=r"(line) : "i"(WARNING));
        __SCT__WARN_trap(bug, size, of, room, line);
        return a;
    }
    return size + a * 20;
}
#else
#define spoken(a) 0
#define counted(a, size, of, room) 0
#endif

#ifdef LINKED
N int slow(int a) { return key_on += a; }
N int fast(int a) { return key_on -= a; }
N int failed(int a) { return key_on ^= a; }
N int after(int a, int b) { return key_on = a * b; }
N int told(const char *s) { return key_on = *s; }
/* that jump alone: `notrace` */
N __attribute__((no_instrument_function)) void nothing(void) { __asm__(""); }
N int idle(int a) {
    nothing();
    return fast(a) + 14;
}
N int calls(int (*f)(int), int a) { return f(a) + 15; }
/* by rsi, whose thunk Ghidra doesn't know: a call, and a jump */
N int asks(int a, int (*f)(int)) { return f(a) + 17; }
N int hands(int a, int (*f)(int)) { return f(a ^ 18); }
/* the last two on the stack, behind what __fentry__'s call leaves there */
N int many(int a, int b, int c, int d, int e, int f, int g, int h) {
    return a + b * c + d * e + f + g * 19 - h;
}
#else
#define many(...) 0
#define asks(a, f) 0
#define hands(a, f) 0
#define idle(a) 0
#define calls(f, a) 0
#endif

int start(int *p) {
    return spoken(p[5]) + only() + idle(p[6]) + warned(p[0], p[1]) + bug(p[2]) + keyed(p[3]) + unkeyed(p[4]) + reads(p) + calls(slow, p[7]) + asks(p[8], slow) + hands(p[9], fast) + many(1, 2, 3, 4, 5, 6, p[10], p[11]) + counted(p[12], p[13], name, p[14]);
}
