// Test fixture of gd (tests/e2e/cxx.rs): the external methods of a
// stripped IOKit driver, whose handlers have no symbols but one.
//
// NewClient hands IOUserClient2022::dispatchExternalMethod one of two
// tables of IOExternalMethodDispatch2022 (0x28 bytes: the handler, the
// scalars and bytes it takes and gives, async allowed, the entitlement it
// needs), the restricted one by a flag, as IOSurface's root client does;
// the restricted entries all hold one handler. _of_no_class hands it a
// table that starts at selector 0x10. Three are left alone: _unread's
// table has a count only memory says; _by_bit and _by_switch pick between
// two entries by the selector's lowest bit and with a jump table.
//
// OldClient hands IOUserClient::externalMethod the selector's one
// IOExternalMethodDispatch (0x18 bytes): below 3 by indexing one of two
// tables, as IOGPUDeviceUserClient does; for 7 an entry a branch picks, for
// 9 one a CSEL does, as AGXDeviceUserClient's; entry 1 has no handler. Its
// first call is a qualified one of an arm64e kext's: through IOUserClient's
// vtable, with the hash of the method's mangled name, 0xb352; the others
// are direct. OldClient passes the dispatch it was given on for any other.
// Built with: clang --target=arm64e-apple-macos14 -c -o dispatch.o dispatch.s

        .text
        .globl  _unread
        .p2align 2
_unread:
        adrp    x3, l_unread@PAGE
        add     x3, x3, l_unread@PAGEOFF
        ldr     x4, [x0, #0x100]
        mov     x5, x0
        mov     x6, #0
        b       __ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv

// NewClient::externalMethod(unsigned int, IOExternalMethodArgumentsOpaque*)
        .globl  __ZN9NewClient14externalMethodEjP31IOExternalMethodArgumentsOpaque
        .p2align 2
__ZN9NewClient14externalMethodEjP31IOExternalMethodArgumentsOpaque:
        adrp    x8, l_restricted@PAGE
        add     x8, x8, l_restricted@PAGEOFF
        ldrb    w9, [x0, #0x127]
        adrp    x10, l_methods@PAGE
        add     x10, x10, l_methods@PAGEOFF
        tst     w9, #0x1
        csel    x3, x10, x8, eq
        mov     w4, #3
        mov     x5, x0
        mov     x6, #0
        b       __ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv

        .globl  _of_no_class
        .p2align 2
_of_no_class:
        sub     w1, w1, #0x10
        adrp    x3, l_plain@PAGE
        add     x3, x3, l_plain@PAGEOFF
        mov     w4, #2
        mov     x5, #0
        mov     x6, #0
        b       __ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv

        .globl  _by_bit
        .p2align 2
_by_bit:
        cmp     w1, #3
        b.hi    Lout
        adrp    x8, l_even@PAGE
        add     x8, x8, l_even@PAGEOFF
        adrp    x9, l_odd@PAGE
        add     x9, x9, l_odd@PAGEOFF
        tst     w1, #0x1
        csel    x3, x8, x9, eq
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
Lout:
        mov     w0, #0
        ret

        .globl  _by_switch
        .p2align 2
_by_switch:
        cmp     w1, #3
        b.hi    Lnone
        adr     x9, Lcases
        ldrsw   x8, [x9, w1, uxtw #2]
        add     x8, x9, x8
        br      x8
Lcases:
        .long   Lcase_even - Lcases, Lcase_odd - Lcases, Lcase_even - Lcases, Lcase_odd - Lcases
Lcase_even:
        adrp    x3, l_even@PAGE
        add     x3, x3, l_even@PAGEOFF
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
Lcase_odd:
        adrp    x3, l_odd@PAGE
        add     x3, x3, l_odd@PAGEOFF
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
Lnone:
        mov     w0, #0
        ret

// OldClient::externalMethod(unsigned int, IOExternalMethodArguments*,
//     IOExternalMethodDispatch*, OSObject*, void*)
        .globl  __ZN9OldClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
        .p2align 2
__ZN9OldClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv:
        cmp     w1, #2
        b.hi    Lmore
        ldrb    w9, [x0, #0x100]
        adrp    x8, l_indexed@PAGE
        add     x8, x8, l_indexed@PAGEOFF
        adrp    x10, l_denied@PAGE
        add     x10, x10, l_denied@PAGEOFF
        cmp     w9, #0
        csel    x8, x8, x10, eq
        mov     w9, #0x18
        umaddl  x3, w1, w9, x8
        mov     x4, x0
        adrp    x8, __ZTV12IOUserClient@GOTPAGE
        ldr     x8, [x8, __ZTV12IOUserClient@GOTPAGEOFF]
        add     x6, x8, #0x890
        ldr     x16, [x8, #0x890]
        mov     x17, x6
        movk    x17, #0xb352, lsl #48
        braa    x16, x17
Lmore:
        cmp     w1, #7
        b.ne    Lnine
        adrp    x3, l_seven@PAGE
        add     x3, x3, l_seven@PAGEOFF
        mov     x4, x0
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
Lnine:
        adrp    x8, l_nine@PAGE
        add     x8, x8, l_nine@PAGEOFF
        cmp     w1, #9
        csel    x3, x8, x3, eq
        csel    x4, x0, x4, eq
        b       __ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv

// NewClient::s_close(NewClient*, void*, IOExternalMethodArguments*), selector 2
        .globl  __ZN9NewClient7s_closeEPS_PvP25IOExternalMethodArguments
        .p2align 2
__ZN9NewClient7s_closeEPS_PvP25IOExternalMethodArguments:
        mov     w0, #0
        ret
        .p2align 2
Lopen:                                   // NewClient's selector 0
        mov     w0, #0
        ret
        .p2align 2
Lsubmit:                                 // 1
        ldr     x8, [x2, #0x20]          // arguments->scalarInput
        ldr     x9, [x8]
        str     x9, [x0, #0x130]
        mov     w0, #0
        ret
        .p2align 2
Lrestricted:                             // every restricted one
        mov     w0, #0x2e2
        movk    w0, #0xe000, lsl #16
        ret
        .p2align 2
Lplain:                                  // _of_no_class's
        mov     w0, #0x10
        ret
        .p2align 2
Lunread:                                 // _unread's
        mov     w0, #0x11
        ret
        .p2align 2
Lfirst:                                  // OldClient's selector 0
        mov     w0, #1
        ret
        .p2align 2
Lthird:                                  // 2
        mov     w0, #2
        ret
        .p2align 2
Ldenied:                                 // every denied one
        mov     w0, #0x2c2
        movk    w0, #0xe000, lsl #16
        ret
        .p2align 2
Lseventh:                                // 7
        mov     w0, #7
        ret
        .p2align 2
Lninth:                                  // 9
        mov     w0, #9
        ret

        .section __TEXT,__cstring,cstring_literals
l_entitlement:
        .asciz  "com.test.private.submit"

        .macro  entry handler, scalars_in, size_in, scalars_out, size_out
        .quad   \handler
        .long   \scalars_in, \size_in, \scalars_out, \size_out
        .endm
        .macro  entry2022 handler, scalars_in, size_in, scalars_out, size_out, async, entitlement
        entry   \handler, \scalars_in, \size_in, \scalars_out, \size_out
        .quad   \async, \entitlement
        .endm

        .section __DATA,__const
        .p2align 3
l_methods:
        entry2022 Lopen, 0, 0, 0, 0, 0, 0
        entry2022 Lsubmit, 2, 0x10, 1, 0, 1, l_entitlement
        entry2022 __ZN9NewClient7s_closeEPS_PvP25IOExternalMethodArguments, 0, 0xffffffff, 0, 0, 0, 0
l_restricted:
        .rept   3
        entry2022 Lrestricted, 0, 0, 0, 0, 0, 0
        .endr
l_plain:
        entry2022 Lplain, 1, 0, 0, 0, 0, 0
        entry2022 Lplain, 0, 0, 1, 0, 0, 0
l_unread:
        entry2022 Lunread, 0, 0, 0, 0, 0, 0
l_indexed:
        entry   Lfirst, 1, 0, 0, 0
        entry   0, 0, 0, 0, 0
        entry   Lthird, 0, 0x20, 2, 0
l_denied:
        .rept   3
        entry   Ldenied, 0, 0, 0, 0
        .endr
l_seven:
        entry   Lseventh, 0, 0xffffffff, 0, 0xffffffff
l_nine:
        entry   Lninth, 2, 0, 1, 0
l_even:
        entry   Lunread, 1, 0, 0, 0
l_odd:
        entry   Lunread, 2, 0, 0, 0
