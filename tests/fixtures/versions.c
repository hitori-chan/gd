// gd e2e fixture: a library that exports a name in two versions, at two
// addresses, and imports one that only looks like a mangled name.
// Built with: gcc -O1 -shared -fPIC -nostdlib -Wl,--build-id=none
//   -Wl,--version-script=versions.map -o versions.so versions.c
// versions.map: V1 { global: get; local: *; }; V2 { global: get; use; } V1;
extern int odd(int) __asm__("_ZN99999999999x");

__attribute__((symver("get@V1"))) int get_old(int n) { return n + 1; }
__attribute__((symver("get@@V2"))) int get_new(int n) { return n * 3; }

int use(int n) { return odd(n) + 2; }
