// What a target may be written as: functions of one name, strings that
// differ by case or by an end, one too short for Ghidra to define, and a
// file linked at 0, which Ghidra puts at 0x100000.
// Built with: clang++ --target=x86_64-linux-gnu -O1 -fPIC -shared -nostdlib
//   -fno-asynchronous-unwind-tables targets.cpp -o targets.so
#define OUT __attribute__((noinline))
extern "C" int put(const char *);
namespace geo {
struct Rect { int w, h; OUT int grow(int by); OUT int grow(int x, int y); OUT int grow(const Rect &r) const; OUT int area() const; };
int Rect::grow(int by) { w += by; return put("grow by one side"); }
int Rect::grow(int x, int y) { w += x; h += y; return put("grow by both sides"); }
int Rect::grow(const Rect &r) const { return put("GROW") + r.w; }
int Rect::area() const { return w * h + put("grow"); }
}
OUT int grow(char *p) { return put(p); }
int all(geo::Rect *r, char *p) { return r->grow(1) + r->grow(1, 2) + r->grow(*r) + r->area() + grow(p); }
