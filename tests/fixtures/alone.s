# Functions nothing refers to, in a program without unwind tables, among code
# that only looks like some: what an exception's handler does, a switch's
# cases, an interpreter's labels.
# clang --target=x86_64-linux-gnu -c alone.s && ld.lld -static -s alone.o -o alone
    .text
    .globl _start
    .p2align 4
_start:
    push %rbx
    mov %rdi, %rbx
    call locks
    mov %rbx, %rdi
    call copies
    mov %rbx, %rdi
    call runs
    pop %rbx
    ret

    .p2align 4
locks:                      # with a handler behind its last jump
    push %rbx
    mov %rdi, %rbx
    cmpl $0, (%rdi)
    jne 2f
1:  mov (%rbx), %eax
    pop %rbx
    ret
2:  incl 8(%rbx)
    jmp 1b
    .p2align 4
    endbr64
    mov %rax, %rbx
    mov %rbx, %rdi
    jmp locks

    .p2align 4
first:                      # nothing refers to this one,
    imul $3, 4(%rdi), %eax
    test %eax, %eax
    je 1f
    add 8(%rdi), %eax
1:  ret

    .p2align 4
second:                     # nor to this
    push %rbx
    mov %rdi, %rbx
    call first_helper
    xor 12(%rbx), %eax
    pop %rbx
    ret

    .p2align 4
none:                       # nor to these, of one instruction each
    ret

    .p2align 4
hangs:
    jmp hangs

    .p2align 4
first_helper:
    mov 16(%rdi), %eax
    ret

    .p2align 4
copies:                     # goes on at a case, by how much there is to do
    mov 8(%rdi), %rcx
    shl $5, %rcx
    lea 3f(%rip), %rdx
    add %rcx, %rdx
    jmp *%rdx
    .p2align 5
    mov 16(%rdi), %eax
    mov %eax, 32(%rdi)
    ret
    .p2align 5
    mov 20(%rdi), %eax
    mov %eax, 36(%rdi)
    ret
    .p2align 5
3:  mov 24(%rdi), %eax
    mov %eax, 40(%rdi)
    ret

    .p2align 4
runs:                       # an interpreter, whose program has its labels
    mov (%rdi), %rsi
    xor %eax, %eax
    mov (%rsi), %rdx
    jmp *%rdx
    .p2align 4
    add 8(%rsi), %eax
    add $16, %rsi
    mov (%rsi), %rdx
    jmp *%rdx
    .p2align 4
    sub 8(%rsi), %eax
    add $16, %rsi
    mov (%rsi), %rdx
    jmp *%rdx
    .p2align 4
    lea 1(%rax), %eax
    ret

    .p2align 4
last:
    mov 4(%rdi), %eax
    ret
