// gd e2e fixture: memory reached through parameters, globals and helpers.
// Built with: clang++ --target=x86_64-linux-gnu -O1 -fno-inline -fno-asynchronous-unwind-tables -c access.cpp
#define OUT __attribute__((noinline))
struct Ring { unsigned head, tail, slots[6]; };
struct Rec { unsigned id, flags; unsigned long size; };

extern "C" {
struct Dev *g_dev;
Rec g_recs[8];

OUT void reg_write(volatile char *regs, unsigned off, unsigned value) {
    *(volatile unsigned *)(regs + 0x100 + off) = value;
}
OUT unsigned reg_read(volatile char *regs, unsigned off) {
    return *(volatile unsigned *)(regs + 0x100 + off);
}
OUT void ring_push(Ring *r, unsigned v) {
    if (r->head < 6) r->slots[r->head] = v;
    r->head = r->head + 1;
}
}

struct Dev {
    Ring *ring;          // 0x0
    unsigned state;      // 0x8
    unsigned mode;       // 0xc
    volatile char *regs; // 0x10
    Ring own;            // 0x18
    void start(int fast);
    unsigned stop();
};
OUT void Dev::start(int fast) {
    reg_write(regs, 0x10, fast ? 5 : 0x12);
    if (mode == 3) ring_push(&own, 0xabc);
    state = 1;
}
OUT unsigned Dev::stop() {
    state = 0;
    return reg_read(regs, 0x14) + ring->tail;
}

extern "C" {
OUT void dev_reset(void) {
    g_dev->state = 7;
    g_dev->ring->tail = 0;
}
OUT unsigned dev_state(void) { return g_dev->state; }
OUT void rec_set(unsigned i, unsigned long n) {
    g_recs[i].size = n;
    g_recs[2].flags = 0x40;
}
OUT unsigned long rec_get(unsigned i) { return g_recs[i].size + g_recs[3].size; }
}
