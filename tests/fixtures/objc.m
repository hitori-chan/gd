/* gd e2e fixture: Objective-C as Apple's compilers build it for arm64,
 * without their SDK: it declares what it uses of the runtime. A send calls
 * the selector's stub (`_objc_msgSend$save:`), which the linker makes; the
 * assembly below is what it would, for some of the selectors. The others'
 * stubs, and NSObject and NSString, are in no image here.
 *
 * Store has a subclass that overrides save:, a category, and an unrelated
 * class with save: twice, an instance's and its own; NSObject gets a
 * category here, though its class is elsewhere, and Panel's superclass is.
 * Built with: clang -target arm64-apple-macos15 -O1 -fno-objc-arc
 *   -fobjc-msgsend-selector-stubs -c -o objc.o objc.m */
__attribute__((objc_root_class)) @interface NSObject { Class isa; }
+ (id)alloc; - (id)init; - (void)reset; - (id)retain;
@end
@interface NSString : NSObject
- (float)floatValue; - (unsigned long)length; - (void)getInto:(id)to as:(int)kind;
@end
@interface NSConstantString : NSString @end
extern id objc_msgSend(id, SEL, ...);
extern void sink(id);

@protocol Saving
- (void)save:(int)n;
@end

@interface Store : NSObject <Saving> { int _count; NSString *_name; Store *_next; }
+ (id)shared;
- (void)save:(int)n;
- (void)save:(int)n as:(NSString *)name;
@end
@interface Disk : Store { long _block; } @end
@interface Named : NSObject { NSString *_title; }
- (id)initWithTitle:(NSString *)title;
@end
@interface View : NSObject { long _frame[3]; } @end      // in another image
@interface Panel : View { int _level; }
- (int)level;
@end
@interface Log : NSObject
+ (void)save:(int)n; - (void)save:(int)n;
@end

@implementation Store
+ (id)shared { return [[Store alloc] init]; }          // a class certain: Store's own init is NSObject's
- (void)save:(int)n { _count = n; [self reset]; }      // reset: Store's, no subclass has one
- (void)reset { [super reset]; _count = 0; }           // NSObject's
- (void)save:(int)n as:(NSString *)name {
	_name = [name retain];
	[_next save:n];                                // a Store or a Disk
	[self save:(int)[name length]];
}
- (float)ratio { return _count * [_name floatValue]; } // an answer in s0
@end

@interface Store (Sync) - (void)sync; @end
@implementation Store (Sync)
- (void)sync { [self save:_count as:_name]; }
@end

@interface NSObject (Dump) - (void)dump; @end
@implementation NSObject (Dump)
- (void)dump { sink(self); }
@end

@implementation Disk
- (void)save:(int)n { [super save:n]; _block++; }
@end

@implementation Named
- (id)initWithTitle:(NSString *)title {
	if ((self = [super init])) _title = title ? title : @"no \"title\"";
	return self;                                   // super's answer, not self
}
- (void)getInto:(id)to as:(int)kind { [_title getInto:to as:kind]; } // both as it got them
@end

@implementation Panel
- (int)level { return _level; }                        // its offset in memory: View may grow
@end

@implementation Log
+ (void)save:(int)n { [[Log alloc] save:n]; }
- (void)save:(int)n { sink(self); }
@end

void use(id x) { [x save:7]; [[Store shared] save:9 as:0]; }
void old(id x) { ((void (*)(id, SEL, int))objc_msgSend)(x, @selector(save:), 3); } // no stub
void log_it(int n) { [Log save:n]; }
extern char store_class[] __asm__("_OBJC_CLASS_$_Store");
static Class kind = (Class)store_class;                                     // Store, until `choose`
void choose(Class c) { kind = c; }
id make(void) { return [kind shared]; }
void again(id x) { [x reset]; }                                             // one jump to the stub

#define STUB(sel, label)                                          \
	__asm__(".section __TEXT,__objc_methname,cstring_literals\n"  \
		"L" #label "_name: .asciz \"" sel "\"\n"              \
		".section __DATA,__objc_selrefs,literal_pointers,no_dead_strip\n" \
		".p2align 3\nL" #label "_ref: .quad L" #label "_name\n" \
		".section __TEXT,__objc_stubs,regular,pure_instructions\n" \
		".p2align 5\n.globl \"_objc_msgSend$" sel "\"\n"      \
		"\"_objc_msgSend$" sel "\":\n"                        \
		"adrp x1, L" #label "_ref@PAGE\n"                     \
		"ldr x1, [x1, L" #label "_ref@PAGEOFF]\n"             \
		"b _objc_msgSend\n.text\n")
STUB("save:", save);
STUB("save:as:", save_as);
STUB("reset", reset);
STUB("floatValue", floatValue);

/* `[x save:1]` or `[x reset]`, as a compiler merges their ends without
 * stubs. (The nop: what is at 0 goes by the assembler's `ltmp0`.) */
__asm__(".text\n.p2align 2\nnop\n.globl _either\n_either:\n"
	"cbz w2, 1f\nadrp x8, Lsave_ref@PAGE\nldr x1, [x8, Lsave_ref@PAGEOFF]\nmov w2, #1\nb 2f\n"
	"1: adrp x8, Lreset_ref@PAGE\nldr x1, [x8, Lreset_ref@PAGEOFF]\n2: b _objc_msgSend\n");

/* What Apple's compiler makes of `sink([s->_name retain])`: retain takes
 * its object where it is. */
__asm__(".text\n.p2align 2\n.globl _keep\n_keep:\n"
	"stp x29, x30, [sp, #-16]!\nldr x8, [x0, #16]\nbl _objc_retain_x8\n"
	"bl _sink\nldp x29, x30, [sp], #16\nret\n");

/* `s->_name = name; [x add:5]`, a selector no method here has: x8 still
 * holds what _name was. */
__asm__(".text\n.p2align 2\n.globl _put\n_put:\n"
	"stp x29, x30, [sp, #-16]!\nldr x8, [x0, #16]\nstr x2, [x0, #16]\n"
	"mov x0, x1\nmov x2, #5\nbl \"_objc_msgSend$add:\"\nldp x29, x30, [sp], #16\nret\n");
