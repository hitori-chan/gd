/* Switches whose index is known to be in range, so not checked, in a file
 * with no unwind tables: only the symbols say how far a function goes, and
 * the tables lie one behind the other.
 * clang --target=i386-linux-gnu -Os -ffreestanding -fno-pic
 *   -fno-asynchronous-unwind-tables -c unchecked.c -o unchecked.o
 * ld.lld -static -e six unchecked.o -o unchecked */
int use(int);

int six(unsigned op, int a) {
    switch (op) {
    case 0: return use(a + 1001);
    case 1: return use(a * 3) + 1002;
    case 2: return a ^ 1003;
    case 3: return use(a - 7) * 1004;
    case 4: return a / 1005;
    case 5: return use(a) - 1006;
    default: __builtin_unreachable();
    }
}

int five(unsigned op, int a) {
    switch (op) {
    case 0: return use(a + 2001);
    case 1: return use(a * 5) + 2002;
    case 2: return a ^ 2003;
    case 3: return use(a - 9) * 2004;
    case 4: return a / 2005;
    default: __builtin_unreachable();
    }
}

__attribute__((noinline)) int use(int a) {
    __asm__ volatile("" : "+r"(a));
    return a + 5;
}
