// The table of functions Go's linker writes (`pclntab`), in each of its four
// versions and on processors Ghidra reads none of it for (bridge/program:
// GoFunctions; bridge/golang: Golang). Nothing refers to most of the
// functions, one right behind the other, and the text before them is none.
//
//   for v in 2:arm:armv7-linux-gnueabi 16:mips:mips-linux-gnu \
//       18:riscv64:riscv64-linux-gnu 20:386:i386-linux-gnu; do
//     IFS=: read version cpu target <<< $v
//     clang --target=$target -fno-pic -DVERSION=$version -c -o t.o pclntab.S
//     ld.lld -static -s t.o -o pclntab_$cpu
//   done
#if __SIZEOF_POINTER__ == 8
#define WORD .quad
#else
#define WORD .long
#endif

#if defined(__arm__)
#define CALL bl
#define RET bx lr
#define LEAST 4
#elif defined(__mips__)
#define CALL jal
#define RET jr $ra
#define LEAST 4
#elif defined(__riscv)
#define CALL jal ra,
#define RET jalr x0, 0(ra)
#define LEAST 4
    .option norelax
    .option norvc
#else
#define CALL call
#define RET ret
#define LEAST 1
#endif

    .text
    .balign 32
text:
    .ascii "\377 Go build ID: \"no code\"\n \377"
    .balign 4
    .globl _start
    .globl __start
_start:
__start:
rt0:
    nop
    CALL further
    CALL main
    CALL throw
main:
    nop
    CALL throw
resumes:
    nop
    CALL deferreturn
    RET
speak:                          // only the table has it
    nop
    nop
    RET
throw:                          // by its name: it never returns
    nop
    RET
deferreturn:
    RET
quiet:                          // and this, but for what is called in it
    nop
further:
    nop
    RET
end:

    .section .gopclntab, "a"
    .balign 32
table:
#if VERSION == 2
    .long 0xfffffffb
#define NAMES table
#define RECORDS table
#elif VERSION == 16
    .long 0xfffffffa
#elif VERSION == 18
    .long 0xfffffff0
#else
    .long 0xfffffff1
#endif
    .byte 0, 0, LEAST, __SIZEOF_POINTER__
    WORD 7                      // functions
#if VERSION > 2
#define NAMES names
#define RECORDS records
    WORD 0                      // files
#if VERSION == 18
    WORD text
#elif VERSION > 18
    WORD 0                      // only `module` has it
#endif
    WORD names - table
    WORD none - table           // units
    WORD none - table           // files
    WORD none - table           // lines
    WORD records - table
none:
    .long 0
names:
    .byte 0
#endif

#if VERSION >= 18
#define START(f) .long f - text
#define PLACE(f) .long f##_is - RECORDS
#else
#define START(f) WORD f
#define PLACE(f) WORD f##_is - RECORDS
#endif
#define ROW(f) START(f); PLACE(f)
#define RECORD(f, resumes) f##_is: START(f); .long f##_name - NAMES, 0, resumes, 0, 0, 0, 0
#define NAME(f, name) f##_name: .asciz name

#if VERSION > 2
    NAME(text, "go:buildid")
    NAME(rt0, "_rt0_linux")
    NAME(main, "main.main")
    NAME(speak, "main.(*Dog).Speak")
    NAME(throw, "runtime.throw")
    NAME(deferreturn, "runtime.deferreturn")
    NAME(quiet, "example.com/pets/cat.Quiet[...]")
    .balign 8
records:
#endif
    ROW(text)
    ROW(rt0)
    ROW(main)
    ROW(speak)
    ROW(throw)
    ROW(deferreturn)
    ROW(quiet)
    START(end)
    .long 0
    .balign __SIZEOF_POINTER__
    RECORD(text, 0)
    RECORD(rt0, 0)
    RECORD(main, resumes + SKIP - main)
    RECORD(speak, 0)
    RECORD(throw, 0)
    RECORD(deferreturn, 0)
    RECORD(quiet, 0)
#if VERSION == 2
    NAME(text, "go.buildid")
    NAME(rt0, "_rt0_linux")
    NAME(main, "main.main")
    NAME(speak, "main.(*Dog).Speak")
    NAME(throw, "runtime.throw")
    NAME(deferreturn, "runtime.deferreturn")
    NAME(quiet, "example.com/pets/cat.Quiet[...]")
#endif
    .set SKIP, LEAST

    .section .go.module, "aw"
    .balign 32
module:                         // runtime.moduledata
#if VERSION > 2
    WORD table
    WORD names, 0, 0            // their names
    WORD none, 0, 0             // units
    WORD none, 0, 0             // files
    WORD none, 0, 0             // lines
    WORD records, 0, 0
    WORD records, 8, 8          // the functions, and an end
    WORD 0                      // which is at an address
    WORD rt0, end               // the first and the last
    WORD text, end
#endif
