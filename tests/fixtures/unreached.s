/* gd e2e fixture: calls in code the decompiler finds unreachable, which
 * its C leaves out (bridge/code/Unreached).
 *
 * Built with:
 *   clang --target=aarch64-linux-gnu -c -o unreached.o unreached.s */
.text
.globl decided
decided:
  stp x29, x30, [sp, #-16]!
  mov w8, #1
  cbnz w8, 1f
  bl  lost
  blr x3
1:
  bl  kept
  ldp x29, x30, [sp], #16
  ret
