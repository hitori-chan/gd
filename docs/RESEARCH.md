# Research

What was measured of Ghidra and of gd. The first four sections, to
[Times](#times), are about one binary, `AGXG15C_1483.macho`, an arm64e kext
of 1.2 MB (2,713 functions): Ghidra 12.2 with JDK 27, one machine, October
2026. Each later one names its own programs and date.

- [Ghidra against IDA on the kext](#ghidra-against-ida-on-the-kext)
- [What the recovery passes fix](#what-the-recovery-passes-fix)
- [What still differs](#what-still-differs)
- [Times](#times)
- [Images of a dyld shared cache](#images-of-a-dyld-shared-cache)
- [Dispatch tables](#dispatch-tables)
- [Objective-C messages](#objective-c-messages)
- [Matching two builds](#matching-two-builds)
- [Go programs](#go-programs)
- [Programs whose answers are known](#programs-whose-answers-are-known)
- [Rust literals](#rust-literals)
- [QA](#qa)

## Ghidra against IDA on the kext

A script asks gd and [rda](https://github.com/hitori-chan/rda) 0.23, a
command line for IDA Pro (here 9.5), the same questions on the same kext, and
sorts every difference into an explained kind, or fails. Before is gd 0.7 on
a project imported without the recovery passes; after is gd 0.8.

| Check | Before | After |
|---|---|---|
| functions | gd 2,841, IDA 2,715; 2,699 in both, 2,543 the same size | gd 2,713, IDA 2,715; 2,713 in both, 2,711 the same size |
| calls to 150 sampled functions | 138 equal | 142 equal |
| `dis` bytes of 75 functions | 75 equal | 75 equal |
| `dec` of 150 functions | 150 decompiled | 150 decompiled |
| `mem read` of 50 addresses | 50 equal | 50 equal |
| 15 C++ checks | 15 passed | 15 passed |
| virtual calls of 37 methods | 17 equal | 37 equal |

Before, `find calls` missed 109 calls whose slot offset is added from a
register and a virtual tail call, and listed 144 calls unnamed whose PAC
discriminator names another method; now the 37 methods' calls are
IDA's.

## What the recovery passes fix

Kinds of error in Ghidra's auto-analysis of the kext, and what the passes
do to each ([Recovery passes](PASSES.md)):

| Kind | Before | The pass |
|---|---|---|
| a function split at `pacibsp` (the entry alone, then a `FUN_` at +4 nothing calls) | 129 | joins them: 129 joined |
| a data symbol made a 1-byte function (`__kalloc_type` views, block literals) | 13 | removes them: 13 removed |
| code left out of a function: arm64e's hardened jump table, whose cases Ghidra can't read | 27 | reads the table and adds the cases: 19 jump tables |
| functions IDA has and Ghidra lacks (a `bti c` landing pad a table points to, a method only its vtable reaches, a loader's `_vfpthunk_`) | 15 | makes them: 14 functions added |

A pass changes only what it recognises exactly; the import prints its
counts (`recovery: 14 functions added, 129 joined, 13 removed, 19 jump
tables`).

## Code a compiler outlined

Programs for AArch64, stripped, with the compiler's names for its parts as
the answers (2026-12-28). In the last three the linker dropped what nothing
uses, so many parts are called once:

| | functions | parts | `Outlined` finds |
|---|---|---|---|
| libgit2 1.5.1 and zlib, clang 23 `-Oz` | 3,178 | 2,030 | 1,973 |
| a Rust program (regex, syn, toml_edit), `opt-level = "z"` | 9,932 | 6,135 | 6,092 |
| AWS-LC, `-Oz` | 1,984 | 1,215 | 1,176 |
| libc++, `-Oz` | 2,086 | 1,002 | 988 |
| zstd, `-Oz` | 539 | 878 | 876 |

It takes none of their functions for a part. The C of libgit2's 1,939
exported functions, held to Ghidra's C of a build without outlining:

| | parameters: equal, fewer, more | as many calls |
|---|---|---|
| Ghidra's analysis | 1,633, **286**, 20 | 943 |
| with the pass | 1,935, **2**, 2 | 1,928 |

Some parts have a fixup, not Ghidra's mark: with it, the C of callers
called a part without its arguments, or ended at a jump to what a register
says.

## What still differs

Every remaining difference is one of these kinds:

| Kind | Count |
|---|---|
| a function IDA has and Ghidra leaves without one | 1 |
| IDA makes a function of a lone `brk` | 1 |
| Ghidra leaves code out of a function (jump table cases, code after a call that doesn't return) | 2 |
| Ghidra resolves a computed call IDA leaves unresolved (through a pointer slot, a block's invoke) | 4 calls |
| Ghidra reads a table of records at a computed jump as its cases (`ldp x16, x9, [x8, #8]; braa`: a tail call), and lists the records' other pointers as callers | 4 calls |

## Times

gd release build, Ghidra 12.2, on a quiet machine (2026-10-29, before the
passes 0.9 to 0.11 add to an import):

| Step | Time |
|---|---|
| `gd open` of the kext: import, analysis, recovery | 84 s |
| a bridge start with the kext's program | 4.6 s |
| `fn get`, once the bridge is up | 8 ms |
| `dec` of `AGXArmFirmware::bootFirmware`, then again (cached) | 0.31 s, 28 ms |
| `xref to AGXArmFirmware::bootFirmware` | 0.27 s |
| `find calls AGXFirmware::bootFirmware` (a scan of every function) | 1.7 s |

Under load the same import took 3 min 33 s: each analysing Ghidra JVM
takes up to its heap, so run one analysis at a time.

## Images of a dyld shared cache

macOS 27.3's arm64e cache: 7 GB in 82 files, 4,141 images. gd release
build, December 2026.

| Image | Mach-O | Taken out in | Peak memory |
|---|---|---|---|
| libobjc.A | 0.5 MB | 16 ms | 8 MB |
| MultitouchSupport | 0.3 MB | 31 ms | 7 MB |
| QuartzCore | 7 MB | 0.2 s | 17 MB |
| MLIR_ML, the largest | 117 MB | 1.3 s | 174 MB |

- All 4,141 come out. Their 21,461 segments are at the addresses the
  cache's `.map` file lists, but the two gd leaves out of libobjc.
- The 296,880 pointers of five images are those a decoder written apart
  from gd's finds.
- `sym copy` names 407 of the 452 addresses MultitouchSupport uses. It
  refers to one of the other 45, a protocol; they are words of its data
  that fall in the cache's range, and at least 20 are no pointers: two
  numbers of 32 bits read as `0x300000010`. QuartzCore has five stubs with
  no name, whose slots are empty: what they import isn't in the cache.
- `strcmp` and `strncmp` go by way of a resolver, which picks one for the
  CPU: 25 functions of the cache do, and only the tables of exports name
  them.

## Dispatch tables

What the pass for [XNU's dispatch
tables](PASSES.md#xnus-dispatch-tables) reads, December 2026. The calls that
may hand a table over are counted in the bytes, by a script: branches to
`IOUserClient2022::dispatchExternalMethod` or a stub that goes there, and the
PAC discriminator of the older `externalMethod`
(`movk x17, #0xb352, lsl #48`).

| Kext | Calls | Tables | Selectors |
|---|---|---|---|
| IOSurface, macOS 27.3 | 1 | 2, by a `csel` | 126 |
| IOSurface, macOS 15.3 | 1 | 2, by a `csel` | 120 |
| AppleJPEGDriver, macOS 27.3 | 1 | 1 | 10 |
| AppleSPU, macOS 15.3 | 10 | 10 | 52 |
| IOAccessoryManager, macOS 15.3 | 12 | 12 | 77 |
| IOHIDFamily, macOS 15.3 | 7 | 4; three calls hand over none | 33 |
| IOGPUFamily, macOS 15.3 | 6 | 4, and 2 entries on their own | 125 |
| RTBuddy, macOS 15.3 | 1 | 0: a pointer checked against its own bounds | 0 |
| ApplePassthroughPPM | 1 | 1 | 41 |
| AGXG15G | 1 | 2 entries on their own (263 and 264) | 2 |

- Every handler in these had a name already: their symbols are kept. A
  kext of macOS 15.3's kernelcache calls the kernel at an address without
  a name, so its `dispatchExternalMethod` tables come with `sym copy`; in
  27.3's a stub has the name.
- A kernel, macOS 27.3's, imported without analysis: `sysent` (558
  entries, 464 handlers), `mach_trap_table` (128, 64 handlers) and 20 MIG
  subsystems, where a script that reads the file finds them by their
  layout too. Every handler that serves one name has it, 525 of them from
  the pass; ten are jumped to by another handler (`pwrite` ends in
  `pwrite_nocancel`), and would be code in its body. Not checked in an
  analyzed kernel.
- Time: 0.3 to 1 s of an import, most of it reading the vtables, which
  other passes need too. In that kernel, 23 s: it makes 906 functions,
  which analysis would have made first.

## Objective-C messages

The messages gd finds against those in the file, macOS 27 binaries,
2026-12-23. For arm64e a script apart from gd's reads the calls of the
selectors' stubs out of the code. x86-64 has no stubs: there it is every
call of `objc_msgSend` whose selector `llvm-objdump` prints.

| Program | In the file | gd has the same | Others gd finds | Receiver's class known |
|---|---|---|---|---|
| thermalmonitord, arm64e | 666 | 666 | 28 to `super` | 448 of 694 |
| powerd, arm64e | 2,940 | 2,940 | 21 to `super` | 1,400 of 2,961 |
| MTLReplayer, arm64e | 775 | 775 | 4 to `super` | 240 of 779 |
| AppleAVEEncoder, arm64e | 98 | 98 | 1 to `super` | 13 of 99 |
| MultitouchSupport, out of a dyld shared cache | 105 | 105 | 3 to `super` | 9 of 108 |
| PassKitUI, the same | 2,919 | 2,914 | 48 to `super` | 846 of 2,962 |
| thermalmonitord, x86-64 | 464 | 464 | 47, their selector in a variable | 295 of 511 |
| AppleAVEEncoder, x86-64 | 83 | 83 | 16 | 13 of 99 |

- PassKitUI's other five are in blocks Ghidra doesn't disassemble: nothing
  in the image calls them, and they end in a jump out of it.
- "Known" is what the code says: `self`, a class by its name, what `alloc`
  gave, a typed instance variable. Many others are what a message
  returned, which only the declarations of other images could tell.
- Three of thermalmonitord's x86-64 calls are the end of two messages the
  compiler merged: gd lists them for both selectors, `llvm-objdump` prints
  one.
- All messages of thermalmonitord (816 functions) take 0.2 s, of powerd
  (3,386) 0.6 s. `xref to` a method takes 0.3 s the first time after a
  change, then 33 ms.
- An import of thermalmonitord takes 27 and 29 s with this, 44 and 45 s
  without, run in turns: Ghidra's analyzer of messages, which decompiles
  every function, is off.

## Matching two builds

`gd diff prog` matches functions by their fingerprints alone
([rda-common](https://github.com/hitori-chan/rda/tree/main/crates/common)).
Measured in December 2026 on eight pairs of files with symbols, seven
arm64e kexts taken out of kernelcaches of two releases and one x86-64
library in two versions. The symbols that name one function on each side
are the truth; the matcher gets the fingerprints without symbols, class
names or vtables (imports stay), as two stripped builds would give them.

- **Precision**: of the matches of two named functions, those with one
  symbol or one demangled name. A class renamed between the releases
  counts as wrong. *Contradicted* leaves those out: the matches where the
  truth has one of the two functions with another.
- **Recall**: of the functions the truth has, those matched right.

| Pair | Functions | Truth | Precision | Contradicted | Recall | Recall, symbols kept |
|---|---|---|---|---|---|---|
| AppleSART | 114, 156 | 110 | 1.000 | 0 | 0.945 | 1.000 |
| AppleSDXC | 466, 810 | 438 | 0.998 | 0 | 0.934 | 0.991 |
| AppleT6031PCIe | 159, 213 | 152 | 0.994 | 0 | 0.987 | 1.000 |
| AppleConvergedIPCOLYBTControl | 958, 1,202 | 945 | 0.995 | 5 | 0.965 | 1.000 |
| IOPCIFamily | 708, 942 | 685 | 0.986 | 5 | 0.939 | 0.996 |
| AppleJPEGDriver | 595, 1,690 | 304 | 0.854 | 1 | 0.901 | 0.997 |
| AppleAVD | 2,878, 2,000 | 728 | 0.906 | 17 | 0.828 | 0.986 |
| libaquamarine (x86-64) | 4,607, 4,659 | 886 | 0.999 | 0 | 0.973 | 1.000 |

- The two worst pairs are drivers rewritten between the releases:
  `AppleAJPEGHal` is `AppleJPEGHal` in the later one, and its methods,
  matched to each other, count as wrong.
- What is missed is mostly functions of two to five instructions that
  many others equal.
- Of the matches with a `confidence` of 0.9 or more, 95 % (AppleAVD) to
  100 % are right; under 0.5 a match is a guess, and `diff addr`,
  `export --for` and `diff fn --depth` don't use it.
- BinDiff 8 on the seven pairs of kexts, exported from the same Ghidra
  programs by its own exporter with the functions' names taken out: recall
  0.17 to 0.47, precision 0.11 to 0.63. Between these releases few
  functions keep their exact code (4 of 958 in the Bluetooth driver), and
  it pairs most of the rest by their order in the file. Without that step:
  recall 0.11 to 0.33, precision 0.23 to 0.93. gd's matcher was tuned on
  these pairs, BinDiff was not.
- Matching takes 0.05 to 1.7 s in a debug build; reading a program's
  fingerprints, 0 to 7 s, once for each state of the program.
- `diff images` matches the same way, from two kernelcache files alone. How
  good that is, and how long it takes: [rda's
  research](https://github.com/hitori-chan/rda/blob/main/docs/RESEARCH.md#diffing).

## Go programs

### Functions

One program of Go 1.27, stripped, against the symbols of the same build with
them (2026-12-24). Ghidra names the functions of the first two by Go's own
tables; of the others it reads none, and there is no unwind table either.
gd 0.11.0 had to go by the code alone there. gd now reads Go's table of
functions on every processor, and names them by it:

| Target | Functions | gd 0.10.0: right, false | gd 0.11.0 | gd |
|---|---|---|---|---|
| amd64 | 1,827 | 1,826, 16 | 1,826, 0 | 1,826, 0 |
| arm64 | 1,788 | 1,787, 20 | 1,787, 0 | 1,787, 0 |
| 386 | 1,854 | 1,466, 36 | 1,819, 36 | 1,853, 36 |
| arm | 1,852 | 1,373, 35 | 1,784, 38 | 1,851, 37 |
| ppc64le | 1,782 | 1,404, 225 | 1,741, 10 | 1,781, 0 |
| riscv64 | 1,736 | 1,387, 1 | 1,530, 1 | 1,735, 0 |
| mips | 1,536 | | | 1,535, 0 |
| mips64 | 1,502 | | next to none | 1,501, 26 |

The one that is missing each time is `runtime.etext`, which marks the end
of the code and is no function.

A goroutine that waits goes on with another stack (`runtime.mcall`), in code
that never returns to who called it, so gd 0.10.0 said the same of all that
waits by it, where it had the names: `runtime.chansend` ended at its first
`gopark`, 1,084 of its 1,160 bytes in no function. On 386, ARM and MIPS64
the false ones are places in `duffcopy` and `duffzero` that calls lead to.
What is left in no function is code Go's compiler has behind a call of
`throw`, which it doesn't know never returns.

### Parameters

Parameters gd gives a Go program's functions, against those the compiler
wrote into the debug information of the same build, unstripped
(2026-12-23). The program is `tests/fixtures/goclient.go`; a function is
right when each argument register and the size used of it are.

| Build | Functions with parameters set | Right | Left alone |
|---|---|---|---|
| Go 1.27.5, macOS arm64 | 1,526 | 1,510 | 156 |
| Go 1.26.0, Linux x86-64 | 1,613 | 1,587 | 172 |

Most of the wrong ones have the right registers, and one of them another
size: a structure's small field the compiler stores as a whole word. Those
left alone are mostly assembly, whose parameters the debug information
doesn't have either.

### Strings

Strings and slices in the data are found by the rules of Ghidra's own
search, but by the bytes first (`GoStrings`), and not in memory the file
has no bytes for. On `yay` (Go 1.27.5, x86-64, 12 MB, 11,395 functions)
both find the same 14,817 of them: Ghidra's in 189 s over the two rounds
of an import, gd's in 5 s. That import takes 333 s.

## Programs whose answers are known

Two checks whose answers come from the compiler and the linker, never from
a disassembler (2026-12-23):

- [retruth](https://github.com/hitori-chan/retruth), a suite gd shares
  with rda, builds small programs for twelve targets and asks about each:
  its functions and their sizes, which never return, who calls whom, a
  call's arguments, constants, a switch's cases, members read and written,
  classes and vtables. [Below](#ghidra-alone-and-gd) is what gd answers.
- Real programs, stripped, against the symbols of their debug files: a
  function is right when gd has one at its start.

| Program (Arch Linux, x86-64) | Functions | Found | Too many | Code in none |
|---|---|---|---|---|
| find (findutils) | 380 | 380 | 0 | 0 |
| tar | 544 | 544 | 0 | 0 |
| readelf (binutils) | 436 | 436 | 0 | 0 |

Ghidra alone had 145 functions too many in readelf: parts of functions gcc
moved away, and what they jump back to.

Without the unwind tables only code says where a function is: a static
program with glibc in it, less those tables, has 1,173 functions, of which
gd 0.10.0 found 792 and gd now 1,072 (2026-12-24), none too many but the
linker's own stubs. Most of the others are `memcpy`, `strcmp` and their
like, written in assembly once for each kind of processor.

### Ghidra alone and gd

`retruth`'s 121 programs, stripped, each asked about twice through gd's
commands: with what Ghidra's analysis leaves (`gd open --no-recover`), and
with gd's recovery (2026-12-25, gd 0.12.0):

<img src="img/research-known.svg" width="720" alt="Of six kinds of question, Ghidra's analysis alone answers between 60 and 96 in 100 as the compiler and the linker do; with gd all but 6 of 8,773 are.">

| Question | Asked | Ghidra alone | gd |
|---|---|---|---|
| a function's start and size | 3,020 | 2,234 | 3,016 |
| every call of a function, and no other | 3,053 | 2,938 | 3,051 |
| the functions that read or write at an offset | 1,560 | 966 | 1,560 |
| the functions that use a variable | 423 | 338 | 423 |
| the functions that never return | 379 | 227 | 379 |
| a string, whole and alone | 338 | 236 | 338 |
| the others: classes, constants, arguments, … | 794 | 747 | 794 |
| **all** | **9,567** | **7,686** | **9,561** |

- Most of it is functions. A stripped program that calls few of its own
  leaves Ghidra nothing to find them by, and what a missing function does is
  missing too: on three targets looked at (x64, win32, ppc64le) that was 166
  of the 174 wrong answers on offsets.
- Ghidra alone also had 101 functions that are none, 91 of them on 64-bit
  PowerPC; gd has none.
- The 6 are known: x86's `int3` after a call that never returns, and a call
  through a variable, by what that holds when the program starts.
- It says how gd does on these programs, not on yours: they are small, and
  gd's faults were found with them and fixed. When it first ran there, on 48
  programs, gd had 639 of 2,582 answers wrong.

## Rust literals

One program with the standard library, stripped, built by rustc 1.100 for
three targets. rustc's own list of its literals (`--emit=llvm-ir`) says what
is right: a string at the same address, of the same length. Those the
compiler made numbers of, which are in no data, are left out (2026-12-23):

<img src="img/research-rust.svg" width="720" alt="Of a Rust program's 43 to 46 literals, Ghidra alone has 5 or 6 as strings of their own on each of three targets; with gd all of them are.">

| Target | Literals (4 bytes on) | Ghidra alone | gd |
|---|---|---|---|
| x86-64, glibc | 43 | 5 | 43 |
| x86-64, musl | 43 | 6 | 43 |
| arm64, musl | 46 | 6 | 46 |

Ghidra has most of the others inside a longer string, and a quarter to a
third in none. For the standard library's there is no such list, so those
were only searched, in the three and in ripgrep (4.3 MB, 3,777 literals; 2 s
of its import), for two run together, cut ones and ones that are mostly no
letters. What that showed is right now, which proves less than the table:
vector constants, one byte sixteen times over, taken for text, and strings
cut where Ghidra has a pointer run along them.

## QA

`tests/qa` on its corpus, 2026-12-23:

| Script | Ghidra 12.2 |
|---|---|
| `reads.py`: against nm and objdump | 74/74 |
| `writes.py`: every write, by its effect | 91/91 |
| `processors.py`: other architectures, bash, Ctrl-C | 55/55 |
