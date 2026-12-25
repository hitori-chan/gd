# gd e2e fixture: names that read as an address, and as an option.
# Built with: as -o odd.o odd.s
    .text
    .globl real, "0x00100000", "00100006", calls
    .type real, @function
real:
    mov $1, %eax
    ret
    .type "0x00100000", @function
"0x00100000":
    mov $2, %eax
    ret
    .type "00100006", @function
"00100006":
    mov $3, %eax
    ret
    .type calls, @function
calls:
    push %rbx
    call "--off"
    mov $4, %eax
    pop %rbx
    ret
    .section .note.GNU-stack, "", @progbits
