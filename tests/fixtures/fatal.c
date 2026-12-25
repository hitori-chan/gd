/* An object file whose functions end in a call that never comes back: of
 * another file's, which only the unwind tables say on RISC-V; of one that
 * returns to others, with x86's padding behind and no tables.
 * clang --target=riscv64-linux-gnu -O2 -ffreestanding -fno-pic
 *   -ffunction-sections -funwind-tables -c fatal.c -o fatal_riscv64.o
 * clang --target=x86_64-linux-gnu -O2 -ffreestanding -fno-pic
 *   -fno-asynchronous-unwind-tables -c fatal.c -o fatal_x86_64.o */
#define N __attribute__((noinline))

__attribute__((noreturn)) void stop(const char *why, int code);
int use(int);
int noted;

/* where the image starts, and nothing refers to it */
N int first(int a) { return use(a + 1) - 3; }

/* a register the caller may read has half of `noted`'s address */
N void report(int code) {
    if (code) {
        noted = code;
        for (;;) __asm__ volatile("");
    }
    noted = 1;
}

N void refuse(int code) { stop("refused", code); }

N int after(int a) { return use(a - 5) ^ 9; }

N void quits(int code) {
    report(code | 1);
    __builtin_unreachable();
}

N int warns(int a) {
    report(0);
    return use(a) + 7;
}

int start(int a) {
    if (a == 77) refuse(a);
    if (a == 78) quits(a);
    return after(a) + warns(a);
}
