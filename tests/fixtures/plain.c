/* For processors of which Ghidra knows variants. Nothing in plain_T.o says
 * which, so the ordinary one is meant; two others say theirs, an e500 in the
 * note an assembler writes and an Andes in the attributes. Built with:
 * clang --target=powerpc-linux-gnu -O2 -ffreestanding -fno-pic -c plain.c -o plain_powerpc.o
 *   and with -DE500 -o plain_e500.o
 * clang --target=riscv32-linux-gnu -march=rv32gc -mabi=ilp32d -O2 -ffreestanding -fno-pic -c plain.c -o plain_riscv32.o
 *   and with -march=rv32gc_xandesperf -o plain_andes.o
 * For Motorola's there is no clang: yaml2obj plain_m68k.yaml -o plain_m68k.o
 *   and, with the lowest of the header's flags set, for a ColdFire:
 *   cp plain_m68k.o plain_coldfire.o
 *   printf '\001' | dd of=plain_coldfire.o bs=1 seek=39 conv=notrunc */
#ifdef E500
__asm__(".section .PPC.EMB.apuinfo, \"\", @note\n"
        "\t.long 8, 8, 2\n"
        "\t.asciz \"APUinfo\"\n"
        "\t.long 0x00400001, 0x01000001\n" /* isel, the vectors */
        "\t.text");
#endif
double scale(double a, double b) { return a * b + a; }
