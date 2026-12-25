/* gd e2e fixture: calls of variadic functions on Apple's arm64, whose
 * arguments after the named ones are on the stack (bridge/program:
 * Variadics): one Ghidra knows (printf), those gd does (NSLog, IOLog), one
 * nobody knows (pack), and messages, by the selector's stub and by
 * objc_msgSend itself.
 * Built with: clang -target arm64-apple-macos15 -O2 -fno-objc-arc
 *   -fobjc-msgsend-selector-stubs -c -o variadic.o variadic.m */
typedef struct objc_selector *SEL;
extern int printf(const char *, ...);
extern void IOLog(const char *, ...);
extern int pack(int, ...);
@interface NSString
+ (id)stringWithFormat:(NSString *)format, ...;
@end
extern void NSLog(NSString *, ...);
extern id objc_msgSend(id, SEL, ...);

int say(int a, long b, const char *s, double d) { return printf("%d %ld %s %f\n", a, b, s, d); }
void kernel(int a, long b) { IOLog("a %d b %ld\n", a, b); }
void app(int a, long b) { NSLog(@"a %d b %ld", a, b); }
int packs(int a, long b, double c) { return pack(3, a, b, c) + 1; }
void none(void) { IOLog("nothing\n"); }
id made(int a, long b) { return [NSString stringWithFormat:@"%d-%ld", a, b]; }
void more(id s, int a, int b) { ((void (*)(id, SEL, id, ...))objc_msgSend)(s, @selector(appendFormat:), @"%d,%d", a, b); }
