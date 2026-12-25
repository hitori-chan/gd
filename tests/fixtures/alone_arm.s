@ 32-bit ARM code that returns as Go's does (`ldr pc, [sp], #n`, `add pc, lr,
@ #0`) and keeps its constants behind itself, with a jump to itself before
@ them, linked at so low an address that small numbers are addresses of code.
@ clang --target=armv7-linux-gnueabi -c alone_arm.s && ld.lld -static -s alone_arm.o -o alone_arm
    .syntax unified
    .arm
    .text
    .globl _start
_start:
    str lr, [sp, #-4]!
    bl picks
    bl keeps
    ldr pc, [sp], #4

picks:                      @ a word in the data is where its condition leads
    str lr, [sp, #-8]!
    cmp r0, #0
    beq part
    bl keeps
    ldr pc, [sp], #8
part:
    mov r0, #7
    ldr pc, [sp], #8

keeps:                      @ its constant ends the code before `lone`
    ldr r1, 1f
    eor r0, r0, r1
    add pc, lr, #0
0:  b 0b
1:  .word 0x12345678

lone:                       @ nothing refers to this one,
    str lr, [sp, #-4]!
    ldr r1, 1f
    bl keeps
    eor r0, r0, r1
    ldr pc, [sp], #4
0:  b 0b
1:  .word 0x9abcdef

alike:                      @ nor to this
    ldr r0, [r0, #4]
    add r0, r0, #1
    add pc, lr, #0

crashes:                    @ nor to this, whose return nothing gets to
    str lr, [sp, #-4]!
    bl keeps
    mov r0, #0
    mov r1, #0
    str r0, [r1]
    ldr pc, [sp], #4

    .section .rodata
    .word 1, part, 1
    .word lone + 4, lone + 8, lone + 12     @ numbers, no table
