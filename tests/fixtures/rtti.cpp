/* gd e2e fixture: run-time type information that isn't ELF's: Microsoft's,
 * and Mach-O's on arm64, whose type names are pointers with their top bit
 * set (bridge/cxx: VtableReader, MsvcRtti).
 *
 * Built with:
 *   clang++ --target=x86_64-pc-windows-msvc -O1 -c rtti.cpp
 *   lld-link /dll /noentry /nodefaultlib /force:unresolved /noimplib
 *     /Brepro /export:make /out:rtti.dll rtti.o
 *   clang++ --target=i686-pc-windows-msvc -O1
 *     -mno-incremental-linker-compatible -c -o rtti32.obj rtti.cpp
 *   clang++ --target=arm64-apple-macos14 -O1 -c -o rtti_macho.o rtti.cpp */
int sink(int);
struct Reader {
  virtual int read(int n) { return sink(n); }
  virtual int peek() { return sink(7); }
  int at = 1;
};
struct Writer {
  virtual int write(int n) { return sink(n + 1); }
  int to = 2;
};
namespace io {
struct File : Reader, Writer {
  int read(int n) override { return sink(n + 2); }
  int write(int n) override { return sink(n + 3); }
  virtual int close() { return sink(4); }
};
template <class T> struct Log : File {
  T lines[4];
  int write(int n) override { return sink(n + 5); }
};
} // namespace io
int use(Reader *r, Writer *w);
extern "C" int make(int n) {
  io::Log<long> log;
  io::File file;
  return use(&log, &file) + n;
}

#ifdef _WIN64
// The runtime's, which every type descriptor points to: no class of the
// program's.
extern "C" int runtime() { return 0; }
extern "C" int (*const type_info_table)() __asm__("??_7type_info@@6B@");
int (*const type_info_table)() = runtime;
#endif
