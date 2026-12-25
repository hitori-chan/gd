// Test fixture of gd (tests/e2e/cxx.rs): a stripped kernel's tables of
// system calls, laid out as XNU's are on arm64 (bsd/sys/sysent.h,
// osfmk/kern/syscall_sw.h, osfmk/mach/mig.h).
//
// syscallnames has each BSD system call's name, sysent (0x18 bytes an
// entry) its handler, a munger for 32-bit arguments, the return type, the
// arguments' count and their bytes; nosys serves 0 ("syscall") and 4 ("old
// creat"), and exit's handler jumps to fork's. mach_syscall_name_table has
// each mach trap's name, mach_trap_table (0x18 bytes) the arguments' count,
// the handler and a munger; kern_invalid serves 0 to 9, and trap 12's
// handler is code inside another function. MIG's subsystem of 3200 to 3202
// has its server routine, the IDs, the biggest reply and a word of 0, then
// 0x20 bytes a routine: the work, the stub, the argument words, the
// descriptors, the reply's and the biggest reply; there is no 3201.
// _too_big is laid out alike, but no routine has its biggest reply.
// _decoy is a run of code pointers as long as sysent, of no such entries.
// Built with: clang --target=arm64-apple-macos14 -c -o systables.o systables.s

        .text
        .globl  _start
        .p2align 2
_start:
        b       _start
        .macro  handler name, value
        .p2align 2
\name:
        mov     w0, #\value
        ret
        .endm
        handler Lnosys, 78
        handler Lfork, 1
Lexit:
        mov     w0, #0
        b       Lfork
        handler Lread, 3
        handler Lkern_invalid, 4
        handler Lvm_allocate, 10
        handler Lserver, 0
        handler Lstub0, 0x40
        handler Lstub2, 0x42
        handler Lwork2, 0x43
        .globl  _swtch_common
        .p2align 2
_swtch_common:
        mov     w0, #12
Linside:
        add     w0, w0, #1
        cbnz    w0, Linside
        ret
        .globl  _reads_it
        .p2align 2
_reads_it:                               // a call of the read handler
        stp     x29, x30, [sp, #-16]!
        bl      Lread
        ldp     x29, x30, [sp], #16
        ret

        .section __TEXT,__cstring,cstring_literals
l_syscall:      .asciz "syscall"
l_exit:         .asciz "exit"
l_fork:         .asciz "fork"
l_read:         .asciz "read"
l_creat:        .asciz "old creat"
l_kern_invalid: .asciz "kern_invalid"
l_vm_allocate:  .asciz "_kernelrpc_mach_vm_allocate_trap"
l_swtch:        .asciz "swtch"

        .macro  call handler, returns, count, bytes
        .quad   \handler, 0
        .long   \returns
        .short  \count, \bytes
        .endm
        .macro  trap count, words, port, handler
        .byte   \count, \words, \port, 0, 0, 0, 0, 0
        .quad   \handler, 0
        .endm

        .section __DATA,__const
        .p2align 3
_decoy:
        .rept   5
        .quad   Lexit, 0, 0xffffffffffffffff
        .endr
Lsysent:
        call    Lnosys, 1, 0, 0
        call    Lexit, 0, 1, 4
        call    Lfork, 1, 0, 0
        call    Lread, 6, 3, 12
        call    Lnosys, 1, 0, 0
        .quad   0
Ltraps:
        .rept   10
        trap    0, 0, 0, Lkern_invalid
        .endr
        trap    4, 5, 0, Lvm_allocate
        trap    0, 0, 0, Lkern_invalid
        trap    0, 0, 0, Linside
        .quad   0
Ltrap_names:
        .rept   10
        .quad   l_kern_invalid
        .endr
        .quad   l_vm_allocate, l_kern_invalid, l_swtch, 0
Lsubsystem:
        .quad   Lserver
        .long   3200, 3203, 0x30, 0
        .quad   0
        .quad   0, Lstub0                // 3200
        .long   5, 0, 0, 0x2c
        .quad   0, 0                     // 3201
        .long   0, 0, 0, 0
        .quad   Lwork2, Lstub2           // 3202
        .long   3, 0, 0, 0x30

_too_big:
        .quad   Lserver
        .long   3300, 3301, 0x40, 0
        .quad   0
        .quad   0, Lstub0
        .long   5, 0, 0, 0x2c

        .section __DATA,__data
        .p2align 3
_other_data:
        .quad   0
Lnames:
        .quad   l_syscall, l_exit, l_fork, l_read, l_creat, 0
