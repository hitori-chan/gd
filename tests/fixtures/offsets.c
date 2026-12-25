/* Accesses at an offset from a pointer, in every way a compiler makes one:
 * each function has offsets no other does, which the comment at its line's end
 * lists, with r and w for what it does there; "-": it has none, as it reads
 * its own frame alone.
 *
 * Built with, for T in x86_64, aarch64 and riscv64 (-march=rv64gc -mabi=lp64d):
 * clang --target=T-linux-gnu -O2 -ffreestanding -fno-stack-protector -fPIC
 *   -shared -nostdlib -fuse-ld=lld -Wl,--unresolved-symbols=ignore-all
 *   -o offsets_T.so offsets.c */
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
#define NI __attribute__((noinline))
#define AT(p, n, T) (*(T volatile *)((char *)(p) + (n)))
extern void *get(int); extern void put(void *);
void *g_root; void *g_tab[8];
/* plain */
NI u32 r_small(void *p) { return AT(p, 0x28c, u32); } // 0x28c r
NI void w_small(void *p, u32 v) { AT(p, 0x29c, u32) = v; } // 0x29c w
NI u8 r_byte(void *p) { return AT(p, 0x2ab, u8); } // 0x2ab r
NI u32 r_past4k(void *p) { return AT(p, 0x1334, u32); } // 0x1334 r
NI void w_past4k(void *p, u32 v) { AT(p, 0x2358, u32) = v; } // 0x2358 w
NI u8 r_far(void *p) { return AT(p, 0x12345, u8); } // 0x12345 r
NI void w_far(void *p, u32 v) { AT(p, 0x23456c, u32) = v; } // 0x23456c w
NI void w_twofar(void *p, u32 v) { AT(p, 0x45678, u32) = v; AT(p, 0x4567c, u32) = v; } // 0x45678 w, 0x4567c w
NI u32 r_neg(void *p) { return AT(p, -0x1d8, u32); } // -0x1d8 r
/* where the pointer comes from */
NI u32 r_global(void) { return AT(g_root, 0x3a4, u32); } // 0x3a4 r
NI u32 r_loaded(void **pp) { return AT(pp[3], 0x3b4, u32); } // 0x3b4 r
NI u32 r_returned(int n) { return AT(get(n), 0x3c4, u32); } // 0x3c4 r
NI u32 r_kept(void *p) { put(p); return AT(p, 0x3d4, u32); } // 0x3d4 r
NI u32 r_either(void *p, void *q, int c) { return AT(c ? p : q, 0x3e4, u32); } // 0x3e4 r
NI u32 r_table(int i) { return AT(g_tab[i], 0x3f4, u32); } // 0x3f4 r
/* loops */
NI u32 loop_same(void *p, int n) { u32 s = 0; for (int i = 0; i < n; i++) s += AT(p, 0x404, u32); return s; } // 0x404 r
struct rec { u32 a, b, c; u32 d; u8 e[32]; };
struct many { u8 pad[0x510]; struct rec r[16]; };
NI u32 loop_field(struct many *m, int n) { u32 s = 0; for (int i = 0; i < n; i++) s += AT(&m->r[i], 0xc, u32); return s; } // 0x51c r
NI void loop_wait(void *p) { while (!(AT(p, 0x614, u32) & 1)) ; } // 0x614 r
NI void loop_list(void *p) { while (p) { AT(p, 0x624, u32) = 0; p = AT(p, 8, void *); } } // 0x624 w
NI void loop_far(void *p, int n) { for (int i = 0; i < n; i++) AT(p, 0x5634, u32) += i; } // 0x5634 rw
NI void loop_call(void *p, int n) { for (int i = 0; i < n; i++) { put(p); AT(p, 0x634, u32) = i; } } // 0x634 w
/* wide accesses that cover it */
struct pr { u8 pad[0x700]; u64 x, y; };
NI u64 pair_second(struct pr *p) { return p->x + p->y; } // 0x708 r
struct blk { u8 pad[0x780]; u64 v[4]; };
NI void copy_in(struct blk *p, u64 *q) { __builtin_memcpy(p->v, q, 32); } // 0x790 w
NI void zero_in(struct blk *p) { __builtin_memset((char *)p + 0x80, 0, 32); } // 0x90 w
/* read-modify-write, atomics, floats */
NI void rmw(void *p) { AT(p, 0x804, u32) |= 4; } // 0x804 rw
NI u32 atom_add(u8 *p) { return __atomic_fetch_add((u32 *)(p + 0x814), 1, __ATOMIC_SEQ_CST); } // 0x814 rw
NI u32 atom_load(u8 *p) { return __atomic_load_n((u32 *)(p + 0x824), __ATOMIC_ACQUIRE); } // 0x824 r
NI void atom_store(u8 *p) { __atomic_store_n((u32 *)(p + 0x834), 7, __ATOMIC_RELEASE); } // 0x834 w
NI int atom_cas(u8 *p, u32 e) { return __atomic_compare_exchange_n((u32 *)(p + 0x844), &e, 9, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE); } // 0x844 rw
NI double r_double(void *p) { return AT(p, 0x858, double); } // 0x858 r
NI void w_float(void *p, float v) { AT(p, 0x864, float) = v; } // 0x864 w
/* its own frame, plain and realigned */
NI u32 stack_obj(void) { u8 s[0xa00]; put(s); return AT(s, 0x8c4, u32); } // -
NI u32 stack_aligned(void) { _Alignas(64) u8 s[0xa00]; put(s); return AT(s, 0x8d4, u32); } // -
NI void stack_aligned_w(int n) { _Alignas(128) u8 s[0xa00]; AT(s, 0x8e4, u32) = n; put(s); } // -
/* an index beside the offset */
NI u8 indexed(u8 *p, u64 i) { return AT(p + i, 0xa14, u8); } // 0xa14 r
NI u32 indexed4(u8 *p, u64 i) { return AT(p + 4 * i, 0xa24, u32); } // 0xa24 r
/* a parameter changed on the way */
NI u32 stepped(u8 *p, int c) { if (c) p += 0x1000; return AT(p, 0xb34, u32); } // 0xb34 r
NI u32 in_switch(void *p, int c) { switch (c) { case 1: return AT(p, 0xc04, u32); case 2: put(p); return AT(p, 0xc14, u32) + 1; case 3: AT(p, 0xc24, u32) = 3; return 7; case 4: return AT(p, 0xc34, u32) * 5; case 9: get(9); return AT(p, 0xc54, u32) ^ 9;} return 0; } // 0xc04 r, 0xc14 r, 0xc24 w, 0xc34 r, 0xc54 r
NI u32 merged(void *p, int c) { switch (c) { case 1: return AT(p, 0xc64, u32); case 2: return AT(p, 0xc74, u32); case 7: return AT(p, 0xc88, u32); } return 0; } // 0xc64 r, 0xc74 r, 0xc88 r
/* many fields of one object, far: a base is shared */
NI void far_many(void *p) { AT(p, 0x9104, u32) = 1; AT(p, 0x9114, u32) = 2; AT(p, 0x9124, u32) = 3; AT(p, 0x9134, u32) = 4; } // 0x9104 w, 0x9114 w, 0x9124 w, 0x9134 w
NI void tail(void *p) { AT(p, 0xd04, u32) = 1; put(p); } // 0xd04 w
/* one of two pointers, each with an offset of its own */
NI u32 choice(u8 *p, u8 *q, int c) { u8 *x; if (c) { put(p); x = p + 0xe00; } else { put(q); x = q + 0xf10; } put(0); return AT(x, 0x24, u32); } // 0xe24 r, 0xf34 r
/* a loop that steps from the end, one with two steps, one over a pointer's own array */
NI void loop_down(u8 *p, int n) { for (u8 *x = p + 0x1048 + 16 * 8; x >= p + 0x1048; x -= 16) { put(0); AT(x, 0, u32) = n; } } // 0x1048 w
NI u32 loop_uneven(u8 *p, int n) { u32 s = 0; u8 *x = p + 0x1108; while (n--) { s += AT(x, 0x10, u32); if (s & 1) x += 8; x += 24; put(0); } return s; } // 0x1118 r
NI void loop_nested(u8 *p, int n) { for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) AT(p + i * 0x60 + j * 8, 0x1204, u32) = i ^ j; } // 0x1204 w
/* a read for its effect alone */
NI void unused(void *p) { (void)AT(p, 0x1304, u32); } // 0x1304 r
NI void unused_loop(void *p, int n) { while (n--) (void)AT(p, 0x1314, u32); } // 0x1314 r
/* text and blocks copied */
extern void *memcpy(void *, const void *, unsigned long); extern void *memset(void *, int, unsigned long);
NI void text_in(u8 *p) { __builtin_memcpy(p + 0x1404, "hello, world of text", 21); } // 0x1408 w
NI void copy_call(u8 *p) { u8 s[0x400]; put(s); memcpy(p + 0x1504, s, 0x400); } // 0x1604 w
NI void copy_from(u8 *p) { u8 s[0x200]; memcpy(s, p + 0x1a04, 0x200); put(s); } // 0x1b04 r
NI void set_call(u8 *p) { memset(p + 0x1d04, 0, 0x300); } // 0x1e04 w
/* inside an inner object got from another */
NI u32 inner(u8 *p) { u8 *q = p + 0x2100; put(q); return AT(q, 0x54, u32); } // 0x2154 r
