/* A raw x86-64 image in which functions only a table names follow a
 * switch's table, and lie behind the switch as its cases do.
 * clang --target=x86_64-linux-gnu -O2 -ffreestanding -fno-pic -ffunction-sections
 *   -fno-asynchronous-unwind-tables -fno-unwind-tables -c behind.c
 * ld.lld -static -e start --strip-all behind.o -o behind */
typedef unsigned int u32;
u32 volatile seen[8];
u32 pick(u32 *p) {
    switch (p[0]) {
    case 0: return p[1];
    case 1: seen[1] = p[2]; return p[2] + 1;
    case 2: p[3] = 3; return 7;
    case 3: return p[4] * 5;
    case 4: seen[2]++; return p[5] ^ 9;
    }
    return 0;
}
u32 called(u32 *p) { return p[1] * 2 + seen[3]; }
u32 one(u32 *p) { return p[2] ^ 0x333 ^ (p[3] >> 3); }
u32 two(u32 *p) { seen[0] = p[6]; return p[5] + 2; }
u32 three(u32 *p) { return p[7] * p[6] + seen[4]; }
u32 (*volatile const table[])(u32 *) = {called, one, two, three};
void start(u32 *p) { for (;;) { seen[p[0] & 7] = called(p); seen[7] = table[seen[6] & 3](p); } }
