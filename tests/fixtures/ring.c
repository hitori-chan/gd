// gd e2e fixture: two builds of a small library, stripped but for what it
// exports, to compare with each other.
// ring1: gcc -O2 -fno-inline -fno-optimize-crc -shared -nostdlib -s -Wl,--build-id=none -Wl,-z,noseparate-code -o ring1 ring.c
// ring2: the same with -DV2: `ring_push` grew, `log_line` came before it,
// `sum16` went, `check` moved to another line, `ring_size` is `ring_len`.
// ring1.json, ring2.json: what `gd raw fingerprints -o json` says of each, for
// the unit tests of the matching (`src/matching/tests.rs`).
typedef unsigned int u32;
typedef unsigned char u8;

struct ring { u32 head, tail, mask, lost; u8 *data; void (*wake)(struct ring *); };

#ifdef V2
#define LINE 240
#define ring_size ring_len
#else
#define LINE 212
#endif

static volatile u32 failures, last_line;
static const char *volatile reason;

static void fail(const char *why, u32 line) {
    reason = why;
    last_line = line;
    failures++;
}

static int check(const struct ring *r) {
    if (r->tail - r->head > r->mask + 1) {
        fail("ring overrun", LINE);
        return 0;
    }
    return 1;
}

#ifdef V2
static u32 log_line(const char *s, u32 seed) {
    u32 h = seed ^ 0x811c9dc5;
    while (*s) h = (h ^ (u8)*s++) * 0x01000193;
    reason = s;
    return h;
}
#else
static u32 sum16(const u8 *p, u32 n) {
    u32 s = 0;
    for (; n > 1; n -= 2, p += 2) s += p[0] << 8 | p[1];
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return ~s & 0xffff;
}
#endif

static u32 crc_step(u32 c, u8 b) {
    c ^= b;
    for (int i = 0; i < 8; i++) c = c >> 1 ^ (c & 1 ? 0xedb88320 : 0);
    return c;
}

static u32 crc(const u8 *p, u32 n) {
    u32 c = ~0u;
    while (n--) c = crc_step(c, *p++);
    return ~c;
}

static void wake_none(struct ring *r) { (void)r; }
static void wake_count(struct ring *r) { r->lost++; }
static void wake_reset(struct ring *r) { r->lost = 0; }
static void (*const wakers[])(struct ring *) = {wake_none, wake_count, wake_reset};

u32 ring_size(const struct ring *r) { return r->tail - r->head; }

void ring_init(struct ring *r, u8 *data, u32 size, u32 how) {
    r->head = r->tail = r->lost = 0;
    r->mask = size - 1;
    r->data = data;
    r->wake = wakers[how % 3];
}

int ring_push(struct ring *r, u8 b) {
    if (!check(r)) return -1;
    if (ring_size(r) > r->mask) {
        r->wake(r);
#ifdef V2
        r->lost += log_line("ring full", r->tail) & 1;
#endif
        return -2;
    }
    r->data[r->tail++ & r->mask] = b;
    return 0;
}

int ring_pop(struct ring *r) {
    if (!check(r) || r->head == r->tail) return -1;
    return r->data[r->head++ & r->mask];
}

u32 ring_digest(struct ring *r) {
    u32 n = ring_size(r);
#ifdef V2
    return crc(r->data, n);
#else
    return crc(r->data, n) ^ sum16(r->data, n);
#endif
}
