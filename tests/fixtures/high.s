// gd e2e fixture: an x86-64 ELF loaded at a kernel-like address, as a
// kernelcache's kext is (fffffe0007004000).
// Built with: as high.s -o high.o && ld -n -Ttext=0xfffffe0007004000 -e _start -o high high.o
        .text
        .globl  _start
_start:
        mov     $60, %eax
        xor     %edi, %edi
        syscall
