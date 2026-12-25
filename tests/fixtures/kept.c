/* gd e2e fixture: a stripped library in which all but `note` and `f` is found
 * by the calls behind the first one of `note` in `f`: `plain`, `gone` and
 * `fill`, and `rare` by one in a case of its switch (`fn noret`). Built with
 *   gcc -O1 -fno-inline -fno-stack-protector -shared -fPIC -fvisibility=hidden \
 *     -fno-asynchronous-unwind-tables -fcf-protection=none -s -o kept.so kept.c */
#define NI __attribute__((noinline))
#define EX __attribute__((visibility("default")))
volatile int sink; int table[64];
static const int magic[4] = {11, 22, 33, 44};
EX NI int note(const char *s) { return sink = s[0]; }
static NI int rare(int a) { sink = a; return (sink = a * 7) + 3; }
static NI int plain(int a) { sink = a; return (sink = a * 5) + 1; }
static NI int gone(int a) { sink = a; return (sink = a * 9) + 2; }
static NI int fill(int *p) { p[0] = sink; p[3] = 5; return sink; }
EX int f(int a) {
    int room[8];
    note("before");
    fill(room);
    table[a & 63] = plain(a) + gone(a) + magic[a & 3] + room[3];
    switch (a) {
    case 0: return note("zero");
    case 1: return sink * 3;
    case 2: return sink ^ 5;
    case 3: return note("three") + 1;
    case 4: return rare(sink) - 9;
    case 5: return sink / 3;
    case 6: return note("six") * 2;
    case 7: return sink & 6;
    }
    return a + room[1];
}
