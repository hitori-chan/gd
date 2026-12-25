/* Calls and jumps with a delay slot, and a switch by a table: patches in the
 * slots and before the table, while gd is told of `jump` or `stop` that it
 * never returns. (rda's noret_switch.c, one of its four.)
 * clang --target=mips-linux-gnu -O1 -ffreestanding -fno-pic -c slots.c -o slots_mips.o
 * clang --target=riscv64-linux-gnu -mno-relax -O1 -ffreestanding -fno-pic -c slots.c -o slots_riscv64.o */
#define N __attribute__((noinline))
volatile int sink;

N void stop(int n) { sink = n > 5 ? n : n + 10; }
N int twice(int n) { stop(n); stop(n + 3); return sink * 3; }
N int tail(int n) { sink = 7; return twice(n + 1); }
N void jump(int n) { sink = n; stop(n * 2); }
N int pick(int n) {
    switch (n) {
    case 0: sink = 4; break;
    case 1: jump(3); sink = 9; break;
    case 2: return tail(n);
    case 3: stop(9); break;
    case 4: sink = 77; /* fall through */
    case 5: sink = 78; break;
    default: sink = 5;
    }
    return sink + 1;
}
