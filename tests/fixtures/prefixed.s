# Functions as Linux has them, with room before each that has a symbol of its
# own: for code to patch in (__pfx_), and for the hash of a type (__cfi_).
# Beside them, a jump table's differences, of 8 bytes for the key.
# clang --target=x86_64-linux-gnu -c -o prefixed.o prefixed.s
        .text
        .macro function name, bind
        .\bind \name
        .type \name, @function
\name:
        .endm
        .macro done name
        .size \name, . - \name
        .endm

        .p2align 4
        function __pfx_helper, local
        .fill 16, 1, 0x90
        done __pfx_helper
        function helper, local
        leal 1(%rdi), %eax
        ret
        done helper

        .p2align 4
        function __pfx_work, globl
        .fill 16, 1, 0x90
        done __pfx_work
        function work, globl
        pushq %rbx
        movl %esi, %ebx
        call helper
        addl %ebx, %eax
        popq %rbx
        ret
        done work

        .p2align 4
        function __cfi_checked, globl
        movl $0x12345678, %eax
        .fill 11, 1, 0x90
        done __cfi_checked
        function checked, globl
        imull $3, %edi, %eax
        ret
        done checked

# one that only looks like it: nothing has the rest of its name
        .p2align 4
        function __pfx_alone, globl
        leal 7(%rdi), %eax
        ret
        done __pfx_alone

# one that never comes back, and the room before the next
        .p2align 4
        function ends, globl
        pushq %rbx
        call panics
        done ends
        .p2align 4
        function __pfx_later, globl
        .fill 16, 1, 0x90
        done __pfx_later
        function later, globl
        leal 9(%rdi), %eax
        ret
        done later

# one whose return is inside its first instruction, `test $0xcc, %bl`
        .p2align 4
        function hidden, globl
        .byte 0xf6
0:      ret
        int3
        lfence
        jmp 0b
        done hidden
        .p2align 4
        function after, globl
        pushq %rbx
        call hidden
        leal 5(%rdi), %eax
        popq %rbx
        ret
        done after

        .section __jump_table, "aw"
        .p2align 3
        .long work - .
        .long helper - .
        .quad another_key + 2 - .
        .quad own_key + 1 - .

        .data
        .quad 0
own_key:
        .quad 5
