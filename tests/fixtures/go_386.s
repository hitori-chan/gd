# Where a Go program goes on that has recovered from a panic, on a processor
# Ghidra reads none of Go's tables for: right behind a call that never
# returns, with a `nop` and a call. Nothing refers to it, and it is no
# function. Ghidra has read the code there or not, by when it found out that
# the call never returns.
#
#   clang --target=i386-linux-gnu -c go_386.s
#   ld.lld -static -s go_386.o -o go_386
    .text
    .globl _start
    .p2align 4
_start:
    call defers
    call early
    cmpl $1, (%esp)
    jne 1f
    call index
1:  cmpl $2, (%esp)
    jne 1f
    call slice
1:  cmpl $3, (%esp)
    jne 1f
    call shift
1:  cmpl $4, (%esp)
    jne 1f
    call divide
1:  call fatal
    int3

    .p2align 4, 0xcc
defers:
    subl $12, %esp
    movl 16(%esp), %eax
    testl %eax, %eax
    je 1f
    call deferreturn
    addl $12, %esp
    ret
1:  movl $7, (%esp)
    call fatal
    nop                         # here
    call deferreturn
    addl $12, %esp
    ret

    # Calls of `bounds` with the next function right behind each: that it never
    # returns is known before anyone reads on.
    .p2align 4, 0xcc
index:
    movl $1, %eax
    call bounds
slice:
    movl $2, %eax
    call bounds
shift:
    movl $3, %eax
    call bounds
divide:
    movl $4, %eax
    call bounds

    .p2align 4, 0xcc
early:
    subl $12, %esp
    cmpl $3, 16(%esp)
    jae 1f
    call deferreturn
    addl $12, %esp
    ret
1:  call bounds
    nop                         # and here
    call deferreturn
    addl $12, %esp
    ret

    .p2align 4, 0xcc
bounds:
    movl %eax, count
1:  jmp 1b

    .p2align 4, 0xcc
deferreturn:
    movl count, %eax
    incl %eax
    movl %eax, count
    ret

    .p2align 4, 0xcc
fatal:                          # *(*int)(nil) = 0
    subl $4, %esp
    xorl %eax, %eax
    movl %eax, (%eax)
    addl $4, %esp
    ret

    .section .go.buildinfo, "aw"
    .ascii "\377 Go buildinf:"
    .byte 4, 2
    .zero 16

    .data
count:
    .long 0
