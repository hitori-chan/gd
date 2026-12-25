/* Tables of the program's own that lie side by side, walked in every way that
 * hides which one it is: the comment at a function's end lists places it
 * reads and writes, and no other function does. `!`: it does not go there.
 *
 * Built with: gcc -O2 -fPIC -fvisibility=hidden -shared -nostdlib -fno-stack-protector
 *   -fcf-protection=none -fno-toplevel-reorder -Wl,-z,noseparate-code
 *   -o globals_x86_64.so globals.c
 * clang --target=aarch64-linux-gnu -O2 -fPIC -fvisibility=hidden -shared -nostdlib -fuse-ld=lld
 *   -fno-unroll-loops -fno-vectorize -Wl,--unresolved-symbols=ignore-all
 *   -o globals_aarch64.so globals.c */
struct rec { long a, b; int c, d[3]; };
#define REC(name) struct rec name[8] = {{1}}
int t_down[8] = {1}, t_next[8] = {1}; REC(t_recs); REC(t_two); REC(t_last); int t_diff[32] = {1}; REC(t_pick); REC(t_one); REC(t_down2); int t_from[16] = {1};
#pragma GCC visibility push(default)
extern void put(long); extern long get(long);
#pragma GCC visibility pop
/* from the end down: its code names the next table */
void down(void) { for (int *x = t_down + 8; x-- > t_down;) { *x = 3; put(0); } } // t_down+0x0 w, t_down+0xc w, t_down+0x1c w, t_next+0x0 !
int next(void) { int s = 0; for (int *x = t_next; x < t_next + 8; x++) { s += *x; put(s); } return s; } // t_next+0x0 r, t_next+0x14 r, t_down+0x1c !
int recs(void) { int s = 0; for (struct rec *x = t_recs + 8; x != t_recs;) { --x; s = s * 3 + x->c; put(s); } return s; } // t_recs+0x10 r, t_recs+0x50 r, t_recs+0xf0 r
/* down, then up from there */
int two(void) { int s = 0; struct rec *x = t_two + 8; do { --x; s = s * 3 + x->c; } while (s != 77 && x != t_two); do { s = s * 5 + x->d[1]; put(s); } while (++x != t_two + 8); return s; } // t_two+0x10 r, t_two+0x90 r, t_two+0x18 r, t_two+0x98 r
/* one more than an index that starts at -1 */
void last(long *q) { int l = -1; for (int n = 0; n < 7; n++) { put(n); t_last[l + 1].b = 3; if (q[n] > 4) l = n; } } // t_last+0x8 w, t_last+0x68 w
/* before and after a place in the middle */
int diff(long a, long b) { return t_diff[16 + a - b]; } // t_diff+0x10 r, t_diff+0x40 r, t_diff+0x60 r
/* the first of them, or the fourth */
long pick(long c) { long s = 0; int i = get(c) ? 0 : 3; do { put(s); s += t_pick[i].d[1]; } while (s & 1); return s; } // t_pick+0x18 r, t_pick+0x78 r
/* one place, not the table's first */
void one(int v) { t_one[5].c = v; } // t_one+0xb0 w
/* down from an element nobody knows */
void down_from(int n) { for (int i = n; i >= 0; i--) { put(i); t_down2[i].c = i; } } // t_down2+0x10 w, t_down2+0x70 w
int up_from(int n) { int s = 0; for (int i = n; i < 16; i++) { put(i); s += t_from[i]; } return s; } // t_from+0x0 r, t_from+0x24 r
