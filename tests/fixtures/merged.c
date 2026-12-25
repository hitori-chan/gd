/* Reads and writes of globals that the C has fewer or more of than the code
 * has instructions: two reads that are one, a vector's store as words.
 * clang --target=armv7-linux-gnueabihf -mfpu=neon -O2 -ffreestanding
 *   -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables
 *   -c merged.c -o merged.o */
#include <arm_neon.h>

int counter, limit, sum;
unsigned block[8], copy[8];

/* two reads of counter, one in the C */
__attribute__((optnone, noinline)) int twice(void) { return counter + counter; }

/* counter read to compare and to add */
__attribute__((optnone, noinline)) void bump(void) {
    if (counter < limit) sum = counter;
}

/* one instruction writes four words */
void fill(unsigned a) { vst1q_u32(block, vdupq_n_u32(a)); }

/* reads four, writes four, further on */
void move(void) { vst1q_u32(copy + 4, vld1q_u32(block + 4)); }

/* a pointer out of an array on the stack, which the call may have changed */
void change(int **);
int kept(int *a, int i) {
    int *in[4] = {a, a + 1, a + 2, a + 3};
    change(in + (i & 3));
    return in[0][4] + in[2][5];
}

/* both by the address of `group`, which nothing else is done with */
struct { int a, b, c; } group;
int parts(void) { return group.b * group.c; }

/* which is given another function, and where a member of it is */
void take(void *, int *);
void give(void) { take(&group, &group.c); }
