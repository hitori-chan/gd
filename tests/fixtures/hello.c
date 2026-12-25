// gd e2e fixture: small C program with known symbols.
// gcc -O0 -no-pie -Wl,--export-dynamic-symbol=main -o hello hello.c
#include <stdio.h>

int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
const char *msg(void) { return "gd-e2e-marker-string"; }

int compute(int a, int b) {
    int r = add(a, b);
    r = mul(r, 2);
    return r;
}

int main(void) {
    int v = compute(21, 21);
    printf("%s: %d\n", msg(), v);
    return v & 1;
}
