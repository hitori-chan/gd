/* gd e2e fixture: code only the unwind tables tell of, or the end of
 * (bridge/recover: Unwind, NoReturn, OpenTables, Pointers), and exception
 * handlers, which `fn gaps` leaves out:
 *
 * - `lonely` has no reference and no symbol once stripped;
 * - `fails` ends in a call of `die`, an import nothing says doesn't return,
 *   right before `after`;
 * - `last` jumps to `next` through the GOT, as a switch jumps;
 * - `hook` has a symbol, by whose size Ghidra types it, not as a pointer;
 * - `kind` has a switch without a check of its index;
 * - `guard` catches what `elsewhere` throws;
 * - a function of one constant has its entry start at a NOP before it, as
 *   glibc's signal trampolines do.
 *
 * Built with:
 *   g++ -O2 -fPIC -fno-plt -fcf-protection=none -shared -nostdlib -s
 *     -o unwind.so unwind.cpp
 *   clang++ --target=armv7-linux-gnueabihf -mthumb -O2 -fPIC -shared
 *     -nostdlib -fuse-ld=lld -s -o unwind_arm.so unwind.cpp
 *   clang++ --target=x86_64-pc-windows-msvc -O2 -DPE -c unwind.cpp
 *   lld-link /dll /noentry /nodefaultlib /force:unresolved /noimplib
 *     /Brepro /out:unwind.dll unwind.o */
#ifdef __clang__
#define KEPT __attribute__((noinline, used))
#else
#define KEPT __attribute__((noipa, used))
#endif
#ifdef PE
#define HIDDEN
#define API extern "C" __declspec(dllexport)
#else
#define HIDDEN __attribute__((visibility("hidden")))
#define API extern "C"
#endif
extern "C" {
extern int elsewhere(int, ...);
extern void die(const char *);
}

HIDDEN KEPT int lonely(int *p) {
  int n = 0;
  while (*p) n += elsewhere(*p++);
  return n;
}

API KEPT int fails(int n) {
  if (n < 10) return elsewhere(n);
  die("too many");
  __builtin_unreachable();
}
static KEPT int after(int n) { return elsewhere(n, 2) + 1; }

API KEPT int next(int n) { return elsewhere(n, 3) * 3; }
API KEPT int last(int n) { return next(n + 1); }

extern "C" int (*const ops[])(int);
int (*const ops[])(int) = {fails, after};
extern "C" int (*hook)(int);
int (*hook)(int) = after;

API KEPT int kind(int k, int n) {
  switch (k) {
  case 0: return elsewhere(100);
  case 1: return elsewhere(111, 1);
  case 2: return n * 7;
  case 3: return elsewhere(133, n);
  case 4: return elsewhere(144, 2, n);
  case 5: return n - 9;
  }
  __builtin_unreachable();
}

#ifndef PE
API KEPT int guard(int n) {
  try {
    return elsewhere(n, 5);
  } catch (int e) {
    return elsewhere(e, 6);
  }
}
#endif

#ifdef __x86_64__
#ifndef PE
__asm__(".pushsection .text.z, \"ax\"\n .p2align 4\n .skip 15, 0xcc\n .cfi_startproc\n"
        " nop\n mov $0x1234, %eax\n ret\n .cfi_endproc\n .popsection");
#endif
#endif
