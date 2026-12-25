// Classes with two bases at one place in an object, of which one is empty and
// has no vtable (bridge/cxx/Places.java): the second `Once` of a class isn't
// where the object starts, as the first is there, but behind `Input`, as the
// next base is.
// - `Window`: `Output` has a vtable of its own, `Once` hasn't;
// - `Speaker`: `Sound` hasn't either, but is in there once;
// - `Remote`: `Foreign` is another library's;
// - `Screen`: `Output` is a virtual base, whose place nothing says.
// Microsoft's ABI puts `Once` there anyway (`Speaker`: not known).
//   clang++ --target=x86_64-linux-gnu -O2 -ffreestanding -nostdlib -fPIC -shared -fuse-ld=lld -Wl,-s
//     -fno-exceptions -fno-threadsafe-statics -Wno-inaccessible-base places.cpp -o places.so
//   clang++ --target=x86_64-pc-windows-msvc -O2 -ffreestanding -Wno-inaccessible-base -c places.cpp -o places.obj
//   lld-link /dll /noentry /nodefaultlib /noimplib /Brepro /out:places.dll places.obj
#ifdef _WIN32
#define API extern "C" __declspec(dllexport) __declspec(noinline)
// The runtime's, which every type descriptor points to.
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=run")
extern "C" int _purecall() { return 0; }
#else
#define API extern "C" __attribute__((noinline))
#endif
volatile int sink;
struct Once {};
struct Input : Once {
  virtual int key(int n) { return sink = n + 1; }
  long long keys = 1;
};
struct Output {
  virtual int draw(int n) { return sink = n + 2; }
  long long drawn = 2;
};
struct Sound {
  virtual int play(int n) = 0;
  long long played = 3;
};
struct Window : Input, Once, Output {
  int draw(int n) override { return sink = n + 4; }
};
struct Speaker : Input, Once, Sound {
  int play(int n) override { return sink = n + 8; }
};
struct Screen : Input, Once, virtual Output {
  int draw(int n) override { return sink = n + 9; }
};
API int use(Input *i, Output *o, Sound *s) {
  return i->key(1) + (o ? o->draw(2) : 0) + (s ? s->play(3) : 0);
}
API int run() {
  Output o;
  Window w;
  Speaker s;
  Screen t;
  return use(&w, &w, &s) + use(&t, &t, &s) + use(&w, &o, 0);
}
#ifndef _WIN32
struct Foreign {
  virtual int far(int n);
  long long f = 5;
};
struct Remote : Input, Once, Foreign {
  int far(int n) override { return sink = n + 6; }
};
API int away(Foreign *);
API int remote() {
  Remote r;
  return away(&r) + r.key(4);
}
#endif
