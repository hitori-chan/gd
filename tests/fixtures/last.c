/* A function that ends with a call of another, behind one of which gd is
 * told that it never returns, and then that it does.
 * clang --target=riscv64-linux-gnu -march=rv64gc -mno-relax -O1 -c last.c -o last_riscv64.o */
__attribute__((noinline)) int may(volatile int *p) { return *p += 1; }

__attribute__((noinline)) int last(volatile int *p, int n) { return *p = n * 3; }

int ends(volatile int *p, int n) {
    if (may(p)) n++;
    return last(p, n);
}
