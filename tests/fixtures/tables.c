/* A program linked where it runs, without symbols or unwind tables: only
 * words in its data say where most functions are, and nothing says which
 * words those are. Beside them, tables that name no function: a switch's,
 * labels, addresses inside functions.
 *
 * clang --target=T -O2 -ffreestanding -fno-pic -ffunction-sections
 *   -fno-asynchronous-unwind-tables -fno-unwind-tables -c tables.c
 * ld.lld -static -e start --strip-all tables.o -o OUT
 * T="arm-linux-gnueabihf -march=armv7-a -mthumb" OUT=tables_thumb,
 * T=x86_64-linux-gnu OUT=tables_x64, T="mips-linux-gnu -mips32r2" OUT=tables_mips,
 * T=powerpc64le-linux-gnu OUT=tables_ppc64, T="i686-linux-gnu -DNO_TEXT" OUT=tables_x86:
 * there `ops` is right behind a switch's table;
 * T="arm-linux-gnueabi -march=armv5te -DPOOL" OUT=tables_arm and
 * T="arm-linux-gnueabi -march=armv5te -mthumb -DNO_TEXT" OUT=tables_thumb1,
 * both with ld.lld --defsym=__sync_val_compare_and_swap_4=touch, the second
 * with --defsym=__aeabi_uidiv=touch too */
typedef unsigned int u32;
#define NI __attribute__((noinline))
u32 volatile seen[8];

u32 twice(u32 *p) { return p[1] * 2; }
/* Thumb: a return the condition picks, then the `push` */
void fill(u32 *p, int n) { for (int i = 0; i < n; i++) { p[i] = seen[i & 7]; seen[0] = i; seen[p[i] & 7]++; } }
u32 third(u32 *p) { return p[2] ^ 0x333 ^ (p[3] >> 3) ^ p[4]; }
/* a case with a call in it starts as a function does */
NI void touch(u32 *p) { seen[7] = (u32)(__UINTPTR_TYPE__)p; }
u32 mixed(u32 *p) {
    switch (p[0] - 1) {
    case 0: return p[1];
    case 1: touch(p); return p[2] + 1;
    case 2: p[3] = 3; return 7;
    case 3: return p[4] * 5;
    case 8: touch(0); return p[5] ^ 9;
    }
    return 0;
}
/* PowerPC's atomic read has a branch to the next instruction */
u32 waits(u32 *p) { return __atomic_load_n(p + 6, __ATOMIC_ACQUIRE); }
/* text right behind a table; MIPS stores it by halves of words */
#ifdef POOL /* a constant behind the function, in front of `lone` */
u32 names(u32 *p) { return p[7] ^ 0x12345678; }
#elif defined NO_TEXT
u32 names(u32 *p) { return p[7]; }
#else
u32 names(u32 *p) { __builtin_memcpy((char *)p + 1, "hello, world of text", 21); return 21; }
#endif
u32 *const ops[] = {(u32 *)twice, (u32 *)fill, (u32 *)third, (u32 *)mixed, (u32 *)waits, (u32 *)names};

/* one word by itself */
u32 lone(u32 *p) { p[3] = 0x1234; return seen[3]; }
struct { u32 kind; u32 (*const hook)(u32 *); u32 size; } const one = {7, lone, 96};

NI u32 interpret(const unsigned char *op, u32 a) {
    static void *const labels[] = {&&add, &&twist, &&halve, &&less, &&end};
    goto *labels[*op++];
add: a += seen[1]; goto *labels[*op++];
twist: a ^= seen[2] << 3; goto *labels[*op++];
halve: a /= 2; seen[4] = a; goto *labels[*op++];
less: a -= 9; seen[5] = a; goto *labels[*op++];
end: return a;
}

NI u32 pick(u32 n, u32 a) {
    switch (n) {
    case 0: seen[1] = a; return 3;
    case 1: seen[2] = a * 3; return a;
    case 2: seen[3] = a + 1; return 9;
    case 3: seen[4] = a - 7; return a ^ 5;
    case 4: seen[5] = a << 3; return 1;
    case 5: seen[6] = a / 3; return a | 1;
    }
    return 0;
}

/* where a fault may come from, and the like */
char *const inside[] = {(char *)interpret + 8, (char *)pick + 12, (char *)interpret + 20, (char *)pick + 16};

u32 start(int i, u32 *p) {
    u32 r = ((u32 (*)(u32 *))ops[i])(p) + one.hook(p) + *inside[i];
    return r + interpret((void *)p, i) + pick(i, r);
}
