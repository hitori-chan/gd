// gd e2e fixture: a function g++ cuts in two whose far part starts with
// where the unwinder goes: with a NOP before it, and nothing that jumps to
// its start, only into its middle (bridge/recover: UnwindTable, Unwind).
//
// - `opens` has such a part, between those of others;
// - `plain` is a function in one piece.
//
// pads.so is stripped. pads_sym.so names pads.debug, which has the symbols,
// one of the part too (`opens(long, long) [clone .cold]`). Built with:
//   g++ -O2 -fcf-protection=none -fPIC -fno-plt -g1 -shared -nostdlib
//     -fdebug-prefix-map=$PWD=. -o pads.full pads.cpp
//   strip -o pads.so pads.full
//   objcopy --only-keep-debug pads.full pads.debug
//   objcopy --add-gnu-debuglink=pads.debug pads.so pads_sym.so
#define KEPT __attribute__((noipa))
extern __attribute__((cold, noreturn)) void fails(long);
extern long two(long, long);
struct Held {
  long n;
  Held(long);
  ~Held();
};

KEPT long opens(long a, long b) {
  Held one(a);
  for (long i = 0; i < b; i++)
    if (a == 15) fails(a);
  for (long i = 0; i < b; i++) {
    if (a == 5) fails(a);
    if (a == 45) fails(a);
  }
  Held last(a);
  return a + last.n + one.n;
}
KEPT long plain(long a) { return two(a, 3) + 5; }
KEPT long closes(long a) {
  Held one(a);
  if (a == 7) fails(one.n);
  Held last(a + 2);
  return two(one.n, last.n) - 2;
}
