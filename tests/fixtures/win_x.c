/* gd e2e fixture: a Windows program with code for two processors (ARM64X):
 * its exception directory has the ARM64 table, behind which the section has
 * another, for x64 (bridge/recover: Unwind).
 *
 * Built with, for each T of aarch64, arm64ec and x86_64:
 *   clang --target=$T-pc-windows-msvc -O1 -c -o $T.obj win_x.c
 *   lld-link /dll /noentry /nodefaultlib /machine:arm64x /force:unresolved
 *     /noimplib /opt:noref /Brepro /out:win_arm64x.dll
 *     aarch64.obj arm64ec.obj x86_64.obj */
#define EXPORT __declspec(dllexport)

#if defined(__arm64ec__)
__declspec(noinline) int noted(int a) { return a ^ 12; }
EXPORT int ec_one(int a) { return noted(a) + 1; }
EXPORT int ec_two(int a) { return noted(a) * noted(a + 1); }
#elif defined(__x86_64__)
extern int noted(int);
EXPORT int x_one(int a) { return noted(a) + 2; }
EXPORT int x_two(int a) { return noted(a) * noted(a + 2); }
#else
__declspec(noinline) int note(int a) { return a ^ 21; }
EXPORT int native_one(int a) { return note(a) + 1; }
EXPORT int native_two(int a) { return note(a) * note(a + 1); }
#endif
