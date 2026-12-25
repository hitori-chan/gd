// gd e2e fixture: two files' classes of one name, each in its own anonymous
// namespace. Built with, for N of 1 and 2:
//   g++ -O1 -fPIC -DN=N -c -o twiceN.o twice.cpp
//   g++ -shared -nostdlib -s -Wl,--build-id=none -o twice.so twice1.o twice2.o
struct Codec {
    virtual int read(int);
    virtual int write(int) = 0;
};
#if N == 1
int Codec::read(int n) { return n; }
#endif
namespace {
struct Impl : Codec {
    int write(int n) override { return n * N; }
#if N == 2
    virtual int flush() { return N; }
#endif
};
}
#define NAME(n) make##n
#define MAKE(n) extern "C" Codec *NAME(n)() { static Impl it; return &it; }
MAKE(N)
