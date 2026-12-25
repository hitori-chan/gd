# Functions nothing refers to: one that asks for more stack first, as Go's do,
# whose prologue behind that starts as a function does, and one that ends in
# a call. Then code with bytes in it that are none.
# clang --target=powerpc64le-linux-gnu -c alone_ppc64.s && ld.lld -static -s alone_ppc64.o -o alone_ppc64
    .abiversion 2
    .text
    .globl _start
    .p2align 4
_start:
    mflr 31
    stdu 31, -32(1)
    bl more
    ld 31, 0(1)
    mtlr 31
    addi 1, 1, 32
    blr
    .p2align 4
deep:
    ld 22, 16(30)
    cmpld 22, 1
    bt 0, 1f
    std 3, 32(1)
    mflr 5
    bl more
    ld 3, 32(1)
    b deep
1:  mflr 31
    stdu 31, -32(1)
    addi 3, 3, 1
    bl more
    ld 31, 0(1)
    mtlr 31
    addi 1, 1, 32
    blr
    .p2align 4
more:
    addi 3, 3, 3
    blr
    .p2align 4
fails:                      # ends in a call that never returns, a `nop` and
    mflr 31                 # zeros behind it
    stdu 31, -32(1)
    bl stop
    nop
    .long 0
    .p2align 4
stop:
    li 0, 1
    sc
    b stop
    .p2align 4
broken:                     # a place to go on behind bytes that are no code
    cmpwi 3, 0
    beq 1f
    bl more
    .long 0, 1, 1
1:  blr
