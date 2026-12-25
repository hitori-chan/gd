/* gd e2e fixture: functions that end with a jump to another, and what
 * Ghidra leaves unsaid of them on ARM and MIPS (bridge/recover: Tails,
 * NoReturn, Relocations; bridge/cxx: VtableReader):
 *
 * - `ends` is only jumped to, by two; nothing calls it;
 * - `twice` jumps to `shown`, which a library calls by its PLT, on Thumb by
 *   a veneer of the linker's;
 * - `loops` never comes back, nor does `gives_up`, which calls it last: a
 *   constant or another function follows;
 * - `one_of` has a switch with cases that share their code, for which the
 *   decompiler prints `default`, and strings on the library's first page;
 * - `Shape`'s methods are in vtables alone, by odd addresses on Thumb.
 *
 * Built with:
 *   clang++ --target=armv7a-linux-gnueabihf -mthumb -O2 -fno-exceptions
 *     -fno-unwind-tables -nostdlib -fuse-ld=lld -s
 *     -shared -fPIC -o tails.so tails.cpp
 *   … -static -fno-pic -Wl,-e,start -o tails.exe tails.cpp
 *   clang++ --target=mips-linux-gnu … as tails.so, -o tails_mips.so
 *   clang++ --target=powerpc64le-linux-gnu … -o tails_ppc64.so */
#define N extern "C" __attribute__((noinline))
#define KEPT N __attribute__((visibility("hidden")))
typedef unsigned u32;

u32 seen;
N void shown(const char *s, u32 x) { seen = s[x]; }
N __attribute__((noreturn)) void loops(u32 x) {
  for (;;) *(volatile u32 *)&seen = x;
}
N void gives_up(u32 x) { loops(x * 7 + seen); }

KEPT u32 ends(u32 *p, u32 x);
N u32 first(u32 *p, u32 x) {
  shown("first", x);
  return ends(p, x + 1);
}
N u32 second(u32 *p, u32 x) {
  shown("second", x);
  return ends(p + 4, x - 1);
}
KEPT u32 ends(u32 *p, u32 x) { return p[0] > x ? p[1] * x + 3 : p[2] ^ x; }

N void twice(u32 x) { shown("twice", x + 2); }
N u32 one_of(u32 *p, u32 x) {
  switch (x) {
  case 0: return p[4] + 1;
  case 1: shown("one", 1); return 2;
  case 2: return p[1] * 9;
  case 3: return first(p, 3);
  case 4:
  case 5:
  case 8: return p[2] - p[0];
  case 6: shown("six", 0); return p[6];
  case 7: return second(p, 7) ^ 5;
  case 9: return p[3] & 0xf0;
  default: return 77;
  }
}

namespace __cxxabiv1 { // what type information points to, here too
struct __class_type_info {
  virtual void a();
};
void __class_type_info::a() {}
} // namespace __cxxabiv1

struct Shape {
  virtual u32 area(u32 x);
  virtual u32 sides();
};
u32 Shape::area(u32 x) { return x * seen; }
u32 Shape::sides() { return seen + 4; }
Shape shape;
Shape *volatile a_shape = &shape;

N u32 start(u32 *p, u32 x) {
  if (x == 9) gives_up(x);
  twice(x);
  return one_of(p, x) + first(p, x) + second(p, x) + a_shape->area(x);
}
