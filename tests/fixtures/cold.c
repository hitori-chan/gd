/* gd e2e fixture: functions gcc cuts in two, the likely code here and the
 * rest far away (`f.cold`), with other functions between (bridge/recover:
 * Unwind, Passes):
 *
 * - `sorts` has a switch whose first case is in its cold part;
 * - `loads` jumps into the middle of its own from several places, and is
 *   jumped back into;
 * - `checks` has one with no frame, that a condition leads to.
 *
 * Built with:
 *   gcc -O2 -fPIC -fno-plt -fcf-protection=none -shared -nostdlib -s
 *     -o cold.so cold.c */
#define KEPT __attribute__((noipa))
extern long two(long, long);
extern __attribute__((cold)) long report(const char *, long);

KEPT long sorts(unsigned k, long x) {
  switch (k) {
  case 0: return report("nothing", x) + 1;
  case 1: return two(x, 1) + 2;
  case 2: return two(x, 2) * 3;
  case 3: return x - 4;
  case 4: return two(x, 4) ^ 5;
  case 5: return x * 6;
  case 6: return two(x, 6) - 7;
  }
  return 0;
}
KEPT long loads(long *p, long n) {
  long sum = 0;
  for (long i = 0; i < n; i++) {
    long v = two(p[i], i);
    if (v < 0) {
      if (v == -1) sum += report("minus one", i);
      else if (v == -2) { sum -= report("minus two", i); p[i] = 0; }
      else return report("other", v);
      sum ^= 5;
    }
    sum += v;
  }
  return sum;
}
KEPT long checks(long *p, long i) {
  if (__builtin_expect(i > 9, 0)) return report("too far", i);
  return p[i];
}
