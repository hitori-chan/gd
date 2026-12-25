// gd e2e fixture: what Ghidra's analysis gets wrong in an arm64e kext, in
// the form the kext has it, for the recovery after analysis
// (bridge/recover/):
//
// - dispatch: a switch through a hardened jump table (the index clamped by
//   csel, the entries offsets from an adr), whose cases Ghidra leaves out;
// - init_engine: an .init_array entry at +4, past its pacibsp, which
//   Ghidra makes a function of its own;
// - kview: a data symbol typed as a function;
// - call_bigm: a virtual call whose slot (0x750) is too far for an ldr's
//   offset, so the code adds it from x17. The discriminators are clang's
//   ptrauth_string_discriminator of _ZN3Big4bigmEv (0x6ae9) and _ZTV3Big
//   (0x5210).
// Built with: clang --target=aarch64-linux-gnu -march=armv8.5-a -c -o recover.o recover.s

        .text
        .globl  dispatch
        .type   dispatch,%function
dispatch:                               // w0: 0..3 → 10..13, else 0
        pacibsp
        mov     w16, w0
        cmp     w16, #3
        b.hi    .Ldefault
        cmp     x16, #3
        csel    x16, x16, xzr, ls
        adrp    x17, .Ltable
        add     x17, x17, :lo12:.Ltable
        ldrsw   x16, [x17, x16, lsl #2]
.Lbase: adr     x17, .Lbase
        add     x16, x17, x16
        br      x16
.Lcase0:
        bti     j
        mov     w0, #10
        b       .Lout
.Lcase1:
        bti     j
        mov     w0, #11
        b       .Lout
.Lcase2:
        bti     j
        mov     w0, #12
        b       .Lout
.Lcase3:
        bti     j
        mov     w0, #13
        b       .Lout
.Ldefault:
        mov     w0, #0
.Lout:
        retab
        .p2align 2
.Ltable:
        .word   .Lcase0-.Lbase
        .word   .Lcase1-.Lbase
        .word   .Lcase2-.Lbase
        .word   .Lcase3-.Lbase
        .size   dispatch, .-dispatch

        .globl  init_engine
        .type   init_engine,%function
init_engine:
        pacibsp
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        mov     w0, #2
        bl      dispatch
        ldp     x29, x30, [sp], #16
        retab
        .size   init_engine, .-init_engine

        .globl  _ZN3Big5smallEv
        .type   _ZN3Big5smallEv,%function
_ZN3Big5smallEv:                        // Big::small, slots 0x0 to 0x748
        mov     w0, #1
        ret
        .size   _ZN3Big5smallEv, .-_ZN3Big5smallEv

        .globl  _ZN3Big4bigmEv
        .type   _ZN3Big4bigmEv,%function
_ZN3Big4bigmEv:                         // Big::bigm, slot 0x750
        mov     w0, #2
        ret
        .size   _ZN3Big4bigmEv, .-_ZN3Big4bigmEv

        .globl  call_bigm
        .type   call_bigm,%function
call_bigm:                              // x0: a Big
        pacibsp
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        ldr     x16, [x0]
        mov     x17, x0
        movk    x17, #0x5210, lsl #48
        autda   x16, x17
        mov     x17, #0x750
        add     x16, x16, x17
        ldr     x8, [x16]
        mov     x9, x16
        mov     x17, x9
        movk    x17, #0x6ae9, lsl #48
        blraa   x8, x17
        ldp     x29, x30, [sp], #16
        retab
        .size   call_bigm, .-call_bigm

        .section .init_array,"aw"
        .p2align 3
        .quad   init_engine+4

        .data
        .globl  kview
        .type   kview,%function
kview:
        .quad   0x1234
        .size   kview, 8

        .section .data.rel.ro,"aw"
        .p2align 3
        .globl  _ZTV3Big
        .type   _ZTV3Big,%object
_ZTV3Big:
        .quad   0
        .quad   0
        .rept   234
        .quad   _ZN3Big5smallEv
        .endr
        .quad   _ZN3Big4bigmEv
        .size   _ZTV3Big, .-_ZTV3Big
