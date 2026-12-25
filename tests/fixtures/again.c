/* What `fn noret note --off` reads again: `f` ends at its first call of
 * `note`, and has a text's address, a switch and what it kept on the stack
 * behind it. Built with, F being `-O1 -ffreestanding -fno-optimize-sibling-calls`,
 *   clang --target=aarch64-linux-gnu $F -c -o again_aarch64.o again.c
 *   clang --target=thumbv7m-none-eabi $F -c -o again_thumb.o again.c
 *   clang --target=mips-linux-gnu -fPIC $F -c -o again_mips.o again.c */
#define NI __attribute__((noinline))
volatile int sink;
int table[64];

NI int note(const char *s) { return sink = s[0]; }
NI int only(int a) { return (sink = a * 7) + 3; }

int f(int a) {
    note("before");
    note("behind");
    table[a & 63] = only(a);
    switch (a) {
    case 0: return note("zero");
    case 1: return sink * 3;
    case 2: return sink ^ 5;
    case 3: return note("three") + 1;
    case 4: return sink - 9;
    case 5: return sink / 3;
    case 6: return note("six") * 2;
    case 7: return sink & 6;
    case 8: return only(sink);
    case 9: return sink | 8;
    }
    return a;
}
