/* Switches with jump tables, on an enum and on characters, and one the
 * compiler made compares of.
 * clang --target=aarch64-linux-gnu -O1 -g -fdebug-compilation-dir=.
 * -mllvm -aarch64-min-jump-table-entries=4 -c switch.c -o switch.o */
enum op { OP_READ = 0x40, OP_WRITE, OP_OPEN, OP_CLOSE, OP_SEEK, OP_STAT };
extern int use(int);
extern void say(const char *);

int dispatch(enum op o, int n) {
    switch (o) {
    case OP_READ:
        say("read");
        n = use(n + 1);
        break;
    case OP_WRITE:
        say("write");
        return use(n * 3);
    case OP_OPEN:
    case OP_CLOSE:
        say("open or close");
        n = use(n);
        break;
    case OP_SEEK:
        say("seek");
        n ^= 5;
        break;
    case OP_STAT:
        say("stat");
        return use(n - 7);
    default:
        return -1;
    }
    return n + 2;
}

int letters(int c) {
    int n = 0;
    while (c) {
        switch (c) {
        case 'a': n += use(10); break;
        case 'b': n ^= use(21); break;
        case 'c': n -= use(33); break;
        case 'd': n *= use(47); break;
        case 'e': n |= use(1); break;
        case 'f': say("f"); break;
        case '\n': return n;
        }
        c = use(c);
    }
    return n;
}

int one(int x) {
    return x == 5 ? use(0x45) : 0;
}
