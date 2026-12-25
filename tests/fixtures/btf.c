/* What a Linux kernel (btf_kernel.btf; btf_vmlinux.o, which says its release), a
 * module of it (btf_module.o), one built outside its tree (btf_outside.o), one
 * without any (btf_plain.o) and an eBPF program (btf_bpf.o) carry of their
 * types, a big-endian kernel's (btf_big.o) and a 32-bit x86's (btf_i386.o).
 * pahole writes it from the debug information, which goes:
 *
 * o="-O2 -ffreestanding -fcf-protection=none -fno-pic -g"
 * gcc $o -DKERNEL -c btf.c -o btf_vmlinux.o && pahole --btf_encode_detached=btf_kernel.btf btf_vmlinux.o && pahole -J btf_vmlinux.o
 * for m in module outside plain; do gcc $o -DMODULE -c btf.c -o btf_$m.o; done
 * pahole -J --btf_base btf_kernel.btf btf_module.o
 * pahole -J --btf_features=default,distilled_base --btf_base btf_kernel.btf btf_outside.o
 * gcc $o -m32 -mregparm=3 -DKERNEL -c btf.c -o btf_i386.o && pahole -J btf_i386.o
 * clang --target=armeb-linux-gnueabi -O2 -ffreestanding -fno-pic -g -DKERNEL -c btf.c -o btf_big.o && pahole -J btf_big.o
 * clang --target=bpf -O2 -g -fdebug-compilation-dir=. -DBPF -c btf.c -o btf_bpf.o
 * llvm-strip -g btf_*.o */
#define N __attribute__((noinline, used))
typedef unsigned int u32;
typedef unsigned long long u64;

struct list { struct list *next, *prev; };
struct nothing {};
struct device;
typedef struct { int counter; } atomic_t;
enum state { STOPPED, RUNNING = 5, BROKEN = -1 };

struct operations {
    int (*start)(struct device *dev, u32 flags);
    void (*log)(struct device *dev, const char *text, ...);
};

struct queue {
    struct nothing lock;
    u32 depth;
    struct device *owner;
    u64 marks[4];
};

struct device {
    const struct operations *ops;
    union {
        struct { u32 major, minor; };
        u64 number;
    };
    struct { short rows, columns; } shape;
    u32 ready : 1, mode : 5, errors : 12;
    atomic_t users;
    enum state state;
    struct queue *queue;
    struct list list;
    char name[8];
    u32 extra[];
};

#ifdef KERNEL
N int device_wait(struct device *dev, u32 ms) { return dev->queue->depth + ms * dev->mode; }
N void device_print(struct device *dev, const char *text, ...) { dev->errors++; }
N u64 device_mark(struct queue *q, u32 which) { return q->marks[which] ^ q->owner->number; }
N int device_errors(struct device *dev) { return dev->ready ? dev->errors : dev->shape.columns; }
/* As the kernel's memcpy: in assembly, so that BTF has it take nothing, */
N void device_copy(void) { __asm__ volatile(""); }
/* and one that does take nothing. */
N void device_sync(void) { __asm__ volatile(""); }
const char linux_banner[] = "Linux version 7.3.10-fixture (gcc) #1 SMP";
#endif

#ifdef MODULE
struct card { struct device dev; };
struct own { struct device *dev; int count; };
extern int device_wait(struct device *dev, u32 ms);
extern void device_print(struct device *dev, const char *text, ...);
extern int unknown(struct own *o);
extern int device_copy(void *to, const void *from, u32 size);
extern void device_sync(void);
struct job { u64 id; struct list link; u32 state; };
__attribute__((section(".modinfo"), used)) static const char vermagic[] = "vermagic=7.3.10-fixture SMP mod_unload";

N int card_start(struct own *o, u32 flags) {
    struct device *dev = o->dev;
    if (dev->mode == 3) device_print(dev, "%s: %d users", dev->name, dev->users.counter);
    o->count += dev->ops->start(dev, flags | dev->minor);
    return device_wait(dev, dev->extra[2]) + unknown(o);
}
N int card_depth(struct own *o) { return o->dev->queue->owner->queue->depth + o->dev->shape.columns; }
N int card_save(struct own *o, struct queue *q) {
    device_sync();
    int failed = device_copy(q->marks, o->dev->name, 8);
    device_sync();
    return failed;
}
#ifdef __x86_64__
/* In assembly, too. */
N void card_raw(void) { __asm__ volatile("mov %rsi, 8(%rdi)"); }
#endif
/* The kernel's container_of: `link` is in a job, whose others are not in it. */
N u64 card_job(struct list *link) {
    struct job *j = (struct job *)((char *)link - 8);
    return link->next ? j->id + j->state : 0;
}
#endif

#ifdef BPF
struct xdp_md { u32 data, data_end; };
struct stats { u64 packets, bytes; };
static void *(*lookup)(void *map, const void *key) = (void *)1;
struct { u32 (*type)[2]; u32 *key; struct stats *value; } counts __attribute__((section(".maps"), used));
extern int measure(struct stats *s, u32 limit) __attribute__((section(".ksyms"))); /* the kernel's */
N int account(struct stats *s, u32 size) { s->packets++; s->bytes += size; return size > 1500; }
__attribute__((section("xdp"), used)) int filter(struct xdp_md *ctx) {
    u32 k = 0;
    struct stats *s = lookup(&counts, &k);
    return s ? account(s, ctx->data_end - ctx->data) + measure(s, 1500) : 0;
}
#endif
