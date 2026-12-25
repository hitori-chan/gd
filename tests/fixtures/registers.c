/* A Cortex-M image whose code goes to a device's registers and to RAM, which
 * the file has nothing of. Built with:
 * clang --target=thumbv7m-none-eabi -O2 -ffreestanding -nostdlib -fuse-ld=lld
 *   -Wl,-Ttext=0x08000000,-Tbss=0x20000000,--no-rosegment -o registers.elf registers.c
 * llvm-objcopy -O binary -j .text registers.elf registers.bin */
typedef unsigned u32; typedef unsigned char u8;
#define NI __attribute__((noinline))
#define R32(a) (*(volatile u32 *)(a))
#define R8(a) (*(volatile u8 *)(a))
__asm__(".section .text,\"ax\"\n .word 0x20005000, reset, stop, stop, stop, stop, stop, 0, 0, 0, 0, stop, stop, 0, stop, stop\n"
        ".globl reset\n.thumb_func\nreset: bl main\n.thumb_func\nstop: b .\n .p2align 4\n");
u32 state[4]; u8 bytes[8];
/* two keys to one register, then one value after another */
NI void unlock(void) { R32(0x40022004) = 0x45670123; R32(0x40022004) = 0xCDEF89AB; R32(0x40022010) = 1; R32(0x40022010) = 0; }
/* a read for its effect, then one register twice */
NI u32 ack(void) { (void)R32(0x40013808); u32 a = R32(0x40013800); u32 b = R32(0x40013800); return a * 3 + b; }
NI void setup(void) { R32(0x40023808) |= 2; R32(0x40023808) |= 4; }
NI void fifo(const u8 *p) { for (int i = 0; i < 4; i++) R8(0x4001380c) = p[i]; R8(0x4001380c) = 1; }
/* RAM: nobody sees the first of two writes */
NI void ram(u32 v) { state[1] = v; bytes[2] = 5; }
int main(void) { unlock(); setup(); fifo((const u8 *)0x08000000); ram(7); return ack(); }
