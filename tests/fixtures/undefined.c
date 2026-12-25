/* Variables of another file, gone into further than a word: what comes next
 * in the linker's list is not it. Built with
 *   clang --target=T -Os -c -ffreestanding -fno-pic -o undefined_X.o undefined.c
 * for X of aarch64, i386, powerpc64le, riscv32 and x86_64 with T=X-linux-gnu,
 * armv7 with T=armv7-linux-gnueabi, thumbv7m with T=thumbv7m-none-eabi,
 * mips with T="mips-linux-gnu -mno-abicalls -G0", riscv64 with
 * T="riscv64-linux-gnu -march=rv64gc -mcmodel=medany -mno-relax";
 * undefined_win32.obj and undefined_win64.obj with i686-pc-windows-msvc and
 * x86_64-pc-windows-msvc, and -mno-incremental-linker-compatible. */
typedef unsigned u32;
struct cpu { u32 word[64]; };
extern struct cpu boot_cpu;
extern u32 beside, table[64], last;
extern void put(u32);
extern u32 *const slots[];
u32 *const entry = &table[33];
u32 family(void) { return boot_cpu.word[10]; }
void mark(u32 v) { boot_cpu.word[63] = v; beside = 1; }
u32 ends(void) { u32 s = 0; for (u32 *x = table + 64; x-- > table;) { s += *x; put(s); } return s; }
u32 near(void) { return last + table[1]; }
