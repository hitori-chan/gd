/* A program under an operating system, as its note says: its first 64 KB are
 * never there, so what writes there means to crash, as Go's runtime does.
 * Nor are its last 4 KB, Linux's error numbers taken for pointers.
 * Built with: clang --target=aarch64-linux-gnu -O2 -ffreestanding -fno-pic
 *   -fno-asynchronous-unwind-tables -c crash.c -o crash.o
 * ld.lld -static -e _start crash.o -o crash */
__attribute__((section(".note.ABI-tag"), used, aligned(4))) static const struct {
    int name, desc, type;
    char gnu[4];
    int os, version[3];
} tag = {4, 16, 1, "GNU", 0, {3, 7, 0}};

__attribute__((noinline)) void crash(void) { *(volatile int *)0x1006 = 0x1006; }
__attribute__((noinline)) int page(void) { return *(volatile int *)0xfeed0008; }
__attribute__((noinline)) long error(void) { return *(volatile long *)-6L; }
void _start(void) {
    if (page() || error()) crash();
    for (;;) ;
}
