// gd e2e fixture: virtual calls on processors whose branches keep the
// instruction set in a target's lowest bit, which the code clears first.
// Built for each T, NAME of armv7-linux-gnueabihf arm (-marm),
// thumbv7-linux-gnueabihf thumb, mips-linux-gnu mips, riscv64-linux-gnu rv64:
//   clang++ --target=T -O1 -fno-rtti -fno-exceptions -ffreestanding -c
//     -o vcalls_NAME.o vcalls.cpp
struct Port {
    virtual int open(int);
    virtual int close();
    virtual int send(const char *, int);
    int fd;
};

int Port::open(int n) { return fd = n; }
int Port::close() { return fd; }
int Port::send(const char *p, int n) { return p[n]; }

int hello(Port *p) { return p->send("hello", 5) + 1; }
int bye(Port *p) { return p->close() + 1; }
