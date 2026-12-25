# gd e2e fixture: an interpreter whose every instruction ends with the jump to
# the next one's code, as CPython's does: 70 jumps by the one table of 70
# cases (bridge/recover: Cases). Nothing checks the index, so Ghidra can't
# read the table; in threaded_masked, of 64, it can. In threaded_looped, of
# 64 too, each goes back to the one jump, and reads a word of `values` by its
# address from before the loop.
#
# Built with:
#   clang --target=x86_64-linux-gnu -nostdlib -static -s
#     -Wl,--build-id=none -o threaded_x64 threaded.s
#   the same with -Wa,--defsym,masked=1 -o threaded_masked
#   and with -Wa,--defsym,looped=1 too, -o threaded_looped
	.altmacro
	.ifdef	masked
	.set	count, 64
	.else
	.set	count, 70
	.endif
	.macro	dispatch
	movzbl	(%rdi), %ecx
	incq	%rdi
	.ifdef	masked
	andl	$63, %ecx
	.endif
	movslq	(%rdx,%rcx,4), %rcx
	addq	%rdx, %rcx
	jmpq	*%rcx
	.endm
	.macro	next
	.ifdef	looped
	jmp	again
	.else
	dispatch
	.endif
	.endm
	.macro	entry n
	.long	.Lop\n - table
	.endm
	.macro	op n
.Lop\n:
	addl	$\n, %eax
	.ifdef	looped
	addl	4*\n(%r8), %eax
	.endif
	next
	.endm

	.text
	.globl	run
	.type	run, @function
run:
	.cfi_startproc
	leaq	table(%rip), %rdx
	movl	%esi, %eax
	.ifdef	looped
	leaq	values(%rip), %r8
	.endif
again:
	dispatch
.Lop0:
	retq
	.set	n, 1
	.rept	count-1
	op	%n
	.set	n, n+1
	.endr
	.cfi_endproc
	.size	run, .-run

	.globl	_start
	.type	_start, @function
_start:
	.cfi_startproc
	leaq	program(%rip), %rdi
	xorl	%esi, %esi
	callq	run
	movl	%eax, %edi
	movl	$60, %eax
	syscall
	hlt
	.cfi_endproc
	.size	_start, .-_start

	.section .rodata
	.p2align 2
table:
	.set	n, 0
	.rept	count
	entry	%n
	.set	n, n+1
	.endr
program:
	.byte	3, 5, 8, 0
	.ifdef	looped
	.p2align 2
values:
	.zero	4*count
	.endif
	.section .note.GNU-stack,"",@progbits
