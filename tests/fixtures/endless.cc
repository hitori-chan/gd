// Ghidra's decompiler never ends with `runs`, as DWARF types it: `main`'s
// address plus what a pointer to a member function adds, where the structure
// has a member at a multiple of its own size; and a function it reads twice,
// for the call of `die` through the GOT.
//   g++ -g -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-plt
//       -fno-asynchronous-unwind-tables -fno-stack-protector
//       -fcf-protection=none -Wl,--build-id=none,-z,now,-z,relro
//       -o endless.so endless.cc
struct Text { char *text; long size; char inside[16]; };
struct Main { void *a, *b, *c, *d; Text name; long count; int run(int); };
struct Tool { const char *name; int when; int (Main::*step)(int); };
extern "C" {
void fill(Main *main, Tool **tool) { main->count = 1; *tool = 0; }
[[noreturn]] void die(int n) { for (;;) n++; }
int runs(int n)
{
	Main main;
	Tool *tool;
	fill(&main, &tool);
	if (!tool)
		die(n);
	return (main.*tool->step)(n) + main.count;
}
int settles(Main *main, Tool *tool, int n) { return (main->*tool->step)(n) + 1; }
}
