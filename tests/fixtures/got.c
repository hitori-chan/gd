/* gd e2e fixture: object files whose code reads addresses from the GOT they
 * don't have yet (bridge/recover/GotLoads.java). What each function does is
 * in its one line.
 *
 * Built, for each T: aarch64-linux-gnu (got_a64.o), riscv64-linux-gnu
 * (got_rv64.o), armv7-linux-gnueabi (got_arm.o), arm64-apple-macos14
 * (got_mac.o) and x86_64-apple-macos14 (got_mac64.o), with
 *   clang --target=T -O1 -fPIC -c got.c */
extern int far_int[]; extern char far_c; extern int ext_fn(int);
char pad[3] = {1,2,3}; char odd = 5; int word = 6; long big[4] = {1,2,3,4};
__attribute__((visibility("default"))) int here(int x) { return x + 1; }
int *pword(void) { return &word; }
char rodd(void) { return odd; }
int rword(void) { return word; }
void wodd(char c) { odd = c; }
long rbig(int i) { return big[i & 3]; }
int rfar(int i) { return far_int[i]; }
char *pfar(void) { return &far_c; }
int (*phere(void))(int) { return here; }
int (*pext(void))(int) { return ext_fn; }
int isodd(char *p) { return p == &odd; }
int callext(int i) { return ext_fn(i); }
