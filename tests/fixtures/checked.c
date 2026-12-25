/* Switches whose checked index goes through the stack to the table, in code
 * without unwind tables: a check from 1 and of a byte.
 * clang --target=x86_64-linux-gnu -O0 -fPIC -fno-asynchronous-unwind-tables
 * -c checked.c -o checked.o */
extern int put(int);
#define C(n) case n: return put(n * 3 + a);

int from_one(int c, int a) {
    switch (c) { C(1) C(2) C(3) C(4) C(5) C(6) C(9) }
    return 0;
}

int of_a_byte(unsigned char c, int a) {
    switch (c) { C(7) C(8) C(9) C(10) C(11) C(12) C(14) }
    return 0;
}
