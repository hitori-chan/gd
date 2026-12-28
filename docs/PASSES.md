# Recovery passes

`gd open` runs these before Ghidra's analysis, between its rounds and at its
end, to add what it leaves out or gets wrong: functions, where they end,
references, calls that never return.
This page has what each does, and how it decides.
[Architecture](ARCHITECTURE.md) has the rest of gd, and
[Research](RESEARCH.md#what-the-recovery-passes-fix) what the passes find.
The files named here are in `bridge/recover/`, unless they say otherwise.

- [The passes](#the-passes), and [how they run](#how-they-run)
- Before the analysis: [the processor](#the-processor), [object
  files](#object-files), [Linux's tables](#linuxs-tables), [64-bit
  PowerPC](#64-bit-powerpc)
- Functions: [cut in pieces](#functions-cut-in-pieces), [reached by a
  pointer](#functions-reached-by-a-pointer), [the unwind
  table](#the-unwind-table), [sizes of symbols](#sizes-of-symbols), [calls
  that never return](#calls-that-never-return), [switches](#switches),
  [jumps to other functions](#jumps-to-other-functions), [functions nothing
  refers to](#functions-nothing-refers-to), [code a compiler
  outlined](#code-a-compiler-outlined)
- References and memory: [addresses and
  pointers](#addresses-and-pointers), [memory outside the
  file](#memory-outside-the-file), [strings](#strings)
- Last: [classes](#classes), [Rust's literals](#rusts-literals), [XNU's
  dispatch tables](#xnus-dispatch-tables), [a Linux kernel's
  types](#a-linux-kernels-types)

## The passes

```mermaid
flowchart TB
    subgraph before [before the analysis]
        direction LR
        a1[Variant] --> a2[Undefined] --> a3[Fixups, Labels] --> a4[Relocations] --> a5[GlobalEntries] --> a6[Linux]
    end
    before --> G[Ghidra's analysis] --> rounds
    subgraph rounds [in rounds, until nothing changes]
        direction LR
        b1[Splits] --> b2[Jumps] --> b3[Entries] --> b4[JumpTables] --> b5[NoReturn] --> b6[Unwind, Leaves] --> b7[Tails] --> b8[OpenTables] --> b9[Pointers]
    end
    rounds --> known
    subgraph known [then]
        direction LR
        c1[Addresses] --> c2[Alone]
    end
    known -->|while the number of functions changes| G
    known --> last
    subgraph last [once that is settled]
        direction LR
        d1[Devices, Outlined] --> d2[VtableLabels, ClassTypes] --> d3[Dispatch] --> d4[Warnings] --> d5[HiddenStrings, RustStrings] --> d6[Kernel]
    end
    last --> E[the baseline export compares with]
```

| Pass | Does |
|---|---|
| [`Variant`](#the-processor) | at import, takes the ordinary processor where Ghidra's loader takes any variant |
| [`Undefined`, `CoffObject`](#object-files) | give each variable of another file room of its own |
| [`Fixups`](#linuxs-tables) | gives an x86 program the call fixups Ghidra lacks or has wrong |
| `Labels` | calls what an assembler's own label (`ltmp0`) is on by its name in the source, and takes the room before each of Linux's functions (`__pfx_f`) for no function; has Ghidra give eBPF's helpers their prototypes |
| [`Relocations`, `Miswritten`, `GotLoads`](#object-files) | apply an object file's relocations that Ghidra leaves or writes wrongly |
| [`GlobalEntries`](#64-bit-powerpc) | makes one function of two entries, finds r2, and gives the functions version 2's calling convention |
| [`Linux`, `Warnings`](#linuxs-tables) | follows warnings, static keys and faults by the kernel's own tables; at the end, gives each warning's call the arguments its message asks for |
| [`Splits`](#functions-cut-in-pieces) | joins functions Ghidra cut in pieces, and removes those it made of data, of fill, or of a handler of exceptions |
| [`Jumps`](#jumps-to-other-functions) | names import stubs, makes those only a jump goes to, and makes jumps out of the program tail calls |
| [`Entries`](#functions-reached-by-a-pointer) | makes functions of a symbol or a landing pad inside other code, and of what a vtable, a table of pointers or a vector table holds |
| [`JumpTables`, `OpenTables`](#switches) | read switches Ghidra can't, and give their cases to the function |
| [`NoReturn`](#calls-that-never-return) | ends functions at calls that never return, and marks the functions that don't |
| [`Unwind`, `Leaves`](#the-unwind-table) | make the functions the exception tables name, and those a Windows program's leave out, and give the parts a compiler moved away back to their functions |
| [`Extents`](#sizes-of-symbols) | takes the symbols' sizes in place of those tables |
| [`Tails`](#jumps-to-other-functions) | makes a function of what others only jump to, on ARM |
| [`Pointers`](#addresses-and-pointers) | makes pointers of relocated words that are bytes to Ghidra |
| [`Addresses`](#addresses-and-pointers) | adds the references of addresses that code makes over two instructions |
| [`Alone`](#functions-nothing-refers-to) | makes functions of code that nothing refers to |
| [`Devices`](#memory-outside-the-file) | makes blocks of the memory code uses that the file has nothing of |
| [`Outlined`, `InPlace`](#code-a-compiler-outlined) | on AArch64, have the code a compiler moved out of several functions into one of its own in its place in their C |
| [`VtableLabels`, `ClassTypes`](#classes) | name where an object's vtable pointer points, and type classes and vtables, so that the C names virtual calls |
| [`Dispatch`](#xnus-dispatch-tables) | names the handlers of external methods, system calls and MIG routines |
| [`HiddenStrings`](#strings) | finds strings that begin right behind other bytes |
| [`RustStrings`](#rusts-literals) | gives each of a Rust program's literals a string of its own |
| [`Kernel`](#a-linux-kernels-types) | at import, reads the types and prototypes of a Linux kernel, its modules and eBPF programs |

What gd does besides for [Go programs](ARCHITECTURE.md#analysis),
[Objective-C](ARCHITECTURE.md#objective-c-sends) and [variadic calls on
Apple's arm64](ARCHITECTURE.md#variadic-calls-on-apples-arm64) is in
Architecture.

## How they run

Ghidra's `reAnalyzeAll` runs until the function count stops changing, three
times at most: its cascading tasks need a second pass. The last one mostly
confirms (11 s of the kext's import), but not always: in binutils'
`readelf` the third finds a function (December 2026).

After each, on import and on `open --analyze`, the passes from `Splits` to
`Alone`, and `GlobalEntries` again, run in rounds until nothing changes, four
at most, so that the next pass of the analysis has the code they brought in.
`Alone`, `Addresses` and the marks on functions that never return wait until
all code is known.

A pass leaves alone what it doesn't recognise exactly. When an analysis runs
again, the passes also leave the functions people made or set something of:
what they removed stays removed, and an end they gave stays (`ByHand.java`
in `bridge/work/`).

What the passes find was measured on an arm64e kext, and on one source built
for fifteen targets, whose symbol tables say what is there
(`tests/fixtures/ports.c` has what Ghidra left undone in them).

## The processor

Ghidra's `.opinion` files may leave several variants of a processor for a
file, and the loader takes the first of a set. For a 32-bit PowerPC ELF file
that was an e500, which has no floating-point registers: its C lost every
`double`. For a 68000's it was a ColdFire, for a 32-bit RISC-V one Andes'.
`Variant.java` asks for the ordinary one, unless the file says it is
another's: ColdFire's bits in `e_flags`, the e500's units in
`.PPC.EMB.apuinfo`, `xandes` in `.riscv.attributes`. Of the 64-bit PowerPC's
the loader's choice is right: Power ISA 3.0, where `default` is older.

## Object files

**Relocations.** `Relocations.java` applies what a loader left where the
format says all about it: a COFF symbol that is a section, i386's offsets
from the GOT. `Miswritten.java` rights what Ghidra writes wrongly:

- on RISC-V a store's offset, whose halves it swaps, and `32_PCREL`, `SET32`
  and `SET16`, of which it computes the value and writes a 0: the unwind
  tables of an object file named no function;
- on 64-bit little-endian PowerPC `ld` through the TOC;
- an eBPF program's calls of its kernel's functions, which went to
  themselves.

It also applies x86-64's `.quad key - .`, which every Linux module has and
Ghidra leaves.

Of the relocations nothing applies, `open` says how many there are, `info`
which, and `dis` where.

**Loads from the GOT.** Code that takes a symbol's address from the GOT,
which an object file doesn't have yet, Ghidra gets wrong for most
processors: Mach-O's and RISC-V's loads read the symbol itself, AArch64's
miss the slot by a scale of 8, ARM's have nothing applied. `GotLoads.java`
does as the linker for a symbol of the program's own, and makes the load
compute the address. On AArch64 it rights the load's offset, and for ARM,
whose code can't compute it, it makes the GOT.

A MIPS library, no object file, has pages of its own at the start of its GOT,
with no relocation. Ghidra moves them with the image, but for the first
page's, which is 0, so none of the strings there had a use.
`Relocations.java` moves that one too.

**Variables of another file.** An object file or a kernel module says only
the name, and Ghidra puts those a word apart: `boot_cpu + 0x28` was another
symbol. Each that nothing calls gets a page. ELF's loader leaves as much room
as a symbol's size says, so `Undefined.java` has it read the file with such
sizes, while the program keeps the file's bytes. COFF has no sizes, so
`CoffObject.java` moves the variables and applies their relocations again.

## Linux's tables

Linux's own tables say where its code goes, and nothing in the code does.
`Linux.java` reads them before the analysis, in the kernel and its modules:

- `__bug_table` has the traps of warnings (`ud2`, `brk`), which the kernel
  goes on from, unlike a `BUG()`'s; since 6.19 one with a message is on x86
  a call of a function that traps (`ud1`) and returns;
- `__jump_table` has each `nop` that a static key makes a jump while the
  kernel runs, or the other way round;
- `__ex_table` has where code goes on after a read that faults.

Without them a function ended at its first warning: `ovl_parse_param` had
491 of its 1,843 bytes.

After a warning all registers are as they were, so its trap gets a reference
of the kind that has the decompiler take a jump for the exception; a call in
its place would cost every argument behind it. A function that starts with
such a trap is no thunk of the code behind it (`Splits.join`). For the others
the decompiler has nothing to follow, so `dec` says what its C lacks
(`Unreached.apart`, in `bridge/code/`).

In a linked x86 kernel every return may be a jump to `__x86_return_thunk`,
which Ghidra knows by name as a return. A function that does nothing is that
jump alone: 3,468 in Arch's 7.3.10. Ghidra takes each for a thunk, a return
like what it jumps to, and ends its callers at the call. `Linux.java` makes
these jumps returns. The kernel has a second name for the thunk, and for those
of calls through a register, which its symbols have first
(`__pi___x86_indirect_thunk_rax`): `Labels.java` puts the one Ghidra knows
before it. Such a thunk is a call with a trap behind it, and never seems to
return: `NoReturn.java` goes by Ghidra's call fixup instead.

`Fixups.java` gives the program those Ghidra lacks or has wrong: the thunks
of `rsi` and `rdi`, by which 22 calls in that kernel go, and `__fentry__`,
which every function calls first to be traced. Ghidra has it do nothing, and
leaves its return address on the stack: a function's seventh parameter was
taken for the return address, and its eighth for the seventh.

Checked on 512 KB of that kernel's file system code, with its symbols
(December 2026): all code of its 1,940 functions is in them, where gd 0.11.0
left 7 KB out of 169 and took 1,498 for functions that never return.

`__bug_table` also has the source's file and line for each trap and, since
6.19, its condition. They become a comment there: `WARN
fs/overlayfs/export.c:139: dir->d_sb->s_dev != stat.dev`. A kernel built
without `CONFIG_DEBUG_BUGVERBOSE` has no file and line there. A comment that is
there already stays.

Since 6.19 a `WARN` with a message is a call on x86-64, `__WARN_trap(bug, ...)`,
and the message no argument of it: it is in the table, behind `bug`. By the
registers alone the decompiler left one out in 5 of 26 such calls, in ten
modules of a 7.3.10 kernel (December 2026). `Warnings.java` gives each call
what its message asks for, and all 26 are right.

## 64-bit PowerPC

A function of ELFv2 has two entries. Its global one makes r2, by which its
code finds the program's data, from its own address in r12; code with the
same r2 calls the local entry, 8 bytes on. Ghidra has a function at each or,
in a stripped file, at the second alone, which calls go to.

`GlobalEntries.java` finds the first by its two instructions, and takes r2
from them. Ghidra has r2 at the start of `.toc` where a file has one, as
LLVM's linker makes it, and there it is 0x8000 past `.got`. All that code
reads by r2 depends on it: strings, switch tables, the linker's stubs.

After a call through such a stub the caller loads r2 back from the stack.
Ghidra's convention has version 1's places (r2 at 40, the ninth argument at
112), so r2 was lost at the first call. Each function gets version 2's,
`__elfv2`, from Ghidra's own file (`Conventions`, in `bridge/program/`).

A call of the local entry refers to the global one instead, which is where
Ghidra's analysis and the decompiler take a call's target from.

## Functions cut in pieces

`Splits.java` joins a function that Ghidra cut:

- at its first instruction: `pacibsp` alone, then a `FUN_` at +4 that nothing
  calls; or 32-bit x86's `call next; pop eax`, taken for a stub;
- at a `push` further on, for which Ghidra looks: behind `it lt; bx.lt lr`,
  or in a switch's case with a call in it, where only the code before it or
  that switch leads there;
- where only its own conditions lead, as behind the call for more stack that
  a Go function on PowerPC starts with.

It removes what is no function: a data symbol Ghidra made one (`__kalloc_type`
views have no instruction, in a block that doesn't execute), one of nothing
but `nop`s before the next, and one made where a handler of exceptions is,
which is code of the function before.

## Functions reached by a pointer

`Entries.java` makes functions of what no call reaches:

- **Inside other code**: a loader's symbol (`_vfpthunk_`s), or a `bti c`
  landing pad a table points to.
- **In a vtable**: a virtual method only its vtable reaches, in a stripped
  binary.
- **In a table of relocated pointers** (`ops[] = {first, …}`), also where
  Ghidra took the function into a caller that jumps to it.
- **In a vector table**: a raw Cortex-M image's code.

`Words.java` reads tables of pointers in a program linked where it runs and
in a firmware's image, which have no relocations. Three words in a row count,
where each may name a function, or one word that names the place right behind
the end of another function, with nothing between but fill and that
function's constants. The limits:

- Any other place has to be at a multiple of what nearly all functions start
  at. None names a place in the fill itself.
- Go's own tables, of offsets and sizes, aren't read.
- Labels are none (`goto *labels[op]`): the code behind the jump that reads
  the table is one of them, as nothing else leads there, and all are in that
  function. Nor is a place where only a condition of the function around it
  leads.
- In a raw image, or a program linked below 0x110000, any small number is an
  address, so one of the row has to name a function there is, or the place
  right behind the end of one.
- In a raw image of x86's a switch's jump may not be read as code yet. Its
  table is told by the jump's bytes (`ff 24`, and the table's address), and
  the table's end by the limit compared with before the jump.

## The unwind table

`UnwindTable.java` reads what a function's exceptions are handled by:
`.eh_frame`, `.ARM.exidx`, a PE's `.pdata`. `Unwind.java` makes a function
only these name, also where Ghidra took it into one that jumps to it,
through the GOT as a switch jumps or where only plain jumps lead.

**What the tables name that is no function.** On ARM, the place where a
file's code ends. On ARM64 Windows an entry has its code's length, itself or
in `.xdata`, and there it also says that it is a part's: by itself, or by
unwind codes that start with `end_c`.
Where a part is too far for a branch, the linker's jump to it (`adrp x16;
add; br x16`) has an entry too, whose second word ends in 3.

**Parts.** What a compiler moved out of a function (`f.cold`) has an entry of
its own. It goes to the function whose jumps lead there:

- On Windows the table says which entries are parts, and x64's also of which
  function. A jump to anywhere in the part counts, also the linker's own.
- In ELF one is a part for certain if a symbol says so (`f.cold`, the
  program's or a debug file's), or if it starts with a NOP and the place the
  unwinder goes to, which no code leads to (cmake has 55 such). Here too a
  jump to anywhere in it counts.
- Any other in ELF is a part if its first rule places a frame that is there
  already, or a condition leads to its start, and if jumps of one function
  alone lead there. One that is called, or whose address is taken, isn't.

Parts of many functions lie right behind each other. In a 64-bit Windows
program a part may have no entry: it is what jumps back into the middle of a
function, or what only a condition leads to; on ARM64 also a function's code
before it sets up its frame, right before an entry that says part
(`Leaves.java`).

Ghidra makes functions of places in a part and in the function it jumps back
to, and calls of the jumps; of a switch's first case (Shared returns, in the
[Ghidra notes](GHIDRA.md)); and of a case that starts with `sub rsp, 8`.
binutils' `readelf` had 145 of these, now none.

**Functions without an entry.** 64-bit Windows wants a `.pdata` entry of
every function that calls another or moves the stack pointer. Code between
the entries that does neither is a function, whatever refers to it, and what
an entry's code jumps to there is a call of one. Not so one whose own
conditions lead into the middle of another, whose part it is. The table says
which entries are parts, so any other is a function, whatever leads there.

32-bit Windows has no such table. A call that would run on into the linker's
`int3`s ends its function there, and code between two fills of them that
starts at a multiple of 16 is a function (`Fill.java`). In both, a jump
through an import's cell alone is its stub (`Leaves.java`).

**Handlers.** A handler of an exception belongs to the function around it, but
the unwinder alone goes there, so Ghidra has it in none. `fn gaps` leaves
those out and says so (`Handlers.java`, in `bridge/program/`), or most of a
C++ or Rust program's gaps would be that. It also leaves out where a Go
function goes on that has recovered from a panic, which Go's tables say
(Ghidra's label for it, on x86-64 and arm64 alone: `…_deferreturn`; else a
`nop` and a call right behind one that never returns).

## Sizes of symbols

An ELF file without unwind tables may still say how far each function goes:
its symbols have sizes, which Ghidra keeps none of. `Extents.java` has them in
place of a table's entries where there is no `.eh_frame` or `.ARM.exidx`, as
in the Linux kernel, whose ORC is no such table, and `warned.cold` as a part
of `warned`. Ghidra's "Shared Return Calls" is off there from the start: it
took each jump into a cold part for a call.

## Calls that never return

Ghidra knows some functions by name, and guesses at others from three such
calls on. `NoReturn.java` goes by where functions end.

**A call that is a function's last instruction** ends it: a compiler lets no
function run on into another. A trap after the call is code of the function
(`log(); __builtin_trap();`) and says nothing. A Windows compiler does put a
trap after a call that never returns: there the call ends the function once
that is known of what it calls. Of an import, a trap with more code right
behind it (`trace(); __debugbreak(); n = x;`) says that it may come back.
A conditional call (ARM's `blne`) ends nothing.

**What such a call calls** is said never to return only if none of its calls
may come back: `error(1, …)` ends one function, `error(0, …)` doesn't another.
Each call has to end a function, or the code that follows is the unwinder's,
stops, needs a register calls may change (`Needs.java`), or is one more such
block. It does return if a prototype in Ghidra's libraries says so, or if a
function ends with a jump to it, but for a Windows program's: Microsoft's
compiler ends one so at a call of what never returns, too. A Rust function's
type says whether it returns: there it is enough of each call that something
else leads to the code behind it.

**A function never returns** if no path of its own code leaves it. A path
ends in a loop, a trap, a call of what doesn't return or a jump to it, in any
call at the function's end with a function others call right behind it, or in
zeros that are no instruction (PowerPC's traceback table). A return doesn't
count if the code that leads to it stores at address 0, where nothing is
(Go's `*(*int)(nil) = 0`).

In doubt a function returns: where it jumps by a register or into the middle
of an instruction (Linux's `retbleed_untrain_ret` has its return in there),
where code follows a trap that nothing else accounts for, or where it takes
the stack's pointer out of an object's memory (`Switches.java`). Go's `mcall`
goes on with the scheduler's stack and has no return, yet comes back to its
caller once a goroutine runs again, and so does all that waits by it
(`gopark`, `Gosched`).

## Switches

`JumpTables.java` reads arm64e's hardened switch (`cmp; csel; ldrsw; adr;
add; br x16`), whose cases Ghidra leaves out of the function.

`OpenTables.java` reads a switch with no check of its index (a Rust enum, a
`default` that can't be reached): the entries that lead into the function, as
far as the unwind tables say it goes, or the file's symbols where it has no
such tables. Without either, it takes a switch whose check Ghidra can't
follow to it (`-O0`: through the stack), with as many entries as the check
lets through, if all lead into the function. What Ghidra made a function by
its first bytes alone doesn't end the one around it.

## Jumps to other functions

**Tails** (`Tails.java`). On ARM Ghidra has its Shared returns turned off.
What nothing calls is a function there if two others end with a jump to it,
or one alone does past another's start, right after it gave `lr` back its
value. So is a linker's veneer, which a conditional jump may go to as well.

**Stubs of imports** (`Jumps.java`). Ghidra names none of RISC-V's and
LoongArch's PLT, whose jump links a register no function returns by, nor
64-bit PowerPC's, which stores r2 first. A PLT entry that only a computed
jump goes to, as an ARM linker's veneer does, or only tail calls, becomes a
function too; on RISC-V the caller had it.

**Jumps out of the program's memory** (an image of a cache, into another)
are tail calls, one that a patch writes too. Ghidra takes them for jumps to
bad code.

## Functions nothing refers to

Code no table names and nothing refers to is a function (`Alone.java`) where
all around it says so: it is right behind the end of one, reads as code up to
an end of its own, the next function follows, no code outside jumps into it,
and it starts at a multiple of what nearly all functions do. Not what reads a
function's result first (an exception's handler), nor anything behind a jump
to a sum or an interpreter's jumps, whose cases nobody may have read.

The rest stays undefined bytes. `fn gaps` reads them (`Unread.java`, in
`bridge/program/`): a
stretch ends at a jump away or a return, or at a call with zeros behind it
that are no instruction; the constants a function keeps behind itself are
none of it. `fn create` makes the functions you take.

## Code a compiler outlined

LLVM with `-Oz` (Apple's firmware, Swift and Objective-C, Android) moves
instructions that several functions have alike into one of its own,
`OUTLINED_FUNCTION_12`. It is no function: it works on the registers and
the stack of those that call it, sets their `x9`, or saves their `x19`. The
C of the callers lacks what it does, or has parameters nobody passes and
registers nothing sets ([measured](RESEARCH.md#code-a-compiler-outlined)).

`Outlined.java` finds such a part, by the compiler's name or without it. It
is short, has no jump inside and no name, and is called or jumped to, but
nothing points at it. And it does what no whole function does:

- it reads a register no caller sets for a function (`x9` to `x14`, `x19`
  to `x29`), or the flags; one that keeps them all in memory, as `setjmp`
  does, isn't taken for one;
- it changes one of `x19` to `x29` without saving it;
- it returns with a value where no caller looks (`x9`, the flags of a
  `cmp`); a load, a zero or a compare's difference there says nothing, nor
  does one left for a function it jumps to: assembly does that, as XNU's
  `mov x15, #20; b …`, a gate's number;
- it returns with the stack moved;
- without a frame of its own, it passes on an address in the stack, puts
  a register there that it didn't set (`stp x9, x8, [sp]`), or returns
  having put something there: it is its caller's.

Which registers an instruction reads and sets comes from its bits
(`A64.java`): in p-code, `svc` reads nothing. Code with an instruction
that says too little, as `svc`, is no part. Swift's `x20` to `x22`, in
which its functions get and return something, say nothing; nor do any of
these registers where one in 20 of the program's whole functions reads
one at once, as in OCaml, Dart or Haskell; functions nothing refers to
don't count there.

A compiler puts the parts one after another, behind a file's functions.
So one beside them is a part too where it uses the stack without a frame,
or returns with something in `x2` to `x15`, which few functions do; and so
are those between two parts, with nothing else there. One that only reads
`x20` or `x22`, as Swift's functions do, is one right beside a part. Go's compiler makes none.

**In its place** it is by Ghidra's own mark, `inline`, or by a call fixup
of the program's (`outlined_…`, `InPlace.java`), made of what its
instructions do, where the [mark isn't
enough](GHIDRA.md#the-decompiler-and-types): one that goes on to another
function and is there twice, or jumps to where a register says. One of the
latter that a fixup can't say stays a call. A function that is nothing but
a jump to a part is no thunk of it any more, or Ghidra would have that in
place too.

Not found: one at the edge of its kind that does nothing a function
wouldn't, as `mov w0, #3; b …` (up to 3 in 100); its callers' C calls it.

## Addresses and pointers

`Addresses.java` adds references to addresses that code makes over two
instructions or by the program counter (`movw` + `movt`, `lui` + `addi`,
`adrp` + `add`, `adr`). Ghidra refers to memory where it is read, so a table
read by an index had no user, nor a string a function is given: about half of
those with a name, on every processor but x86. gd finds them with Ghidra's
own constant propagation. Two kinds are left out:

- an address that only serves to read and write at constants from there, as
  compilers reach neighbours by one address;
- in a program that can be anywhere, a number that leads to where nothing
  starts.

`Pointers.java` makes a pointer of a relocated word Ghidra has as bytes, as
it types a variable with a symbol by its size alone. `xref to` had none of
its uses.

## Memory outside the file

`Devices.java` makes blocks of the memory code reads and writes that the file
has nothing of: a device's registers, or a raw image's RAM. They are volatile
but for RAM, which is a Cortex-M's by its memory map, else what comes within
16 MB behind the program. The decompiler takes a register for a variable: of
two writes it shows the last (a flash's unlock lost its first key, a FIFO
every byte but one), of two reads one, and none nobody uses.

None are at the first 64 KB of addresses in a program an operating system
runs, where Go's runtime writes to crash, nor at the first 4 KB in any other;
nor in the last page of such a program or of a 64-bit one, where Linux's
error numbers taken for pointers lead. Nor are there any in a Mach-O file,
where such an address is another image's, in a Linux module, or in a program
with relocations nothing applied.

## Strings

`HiddenStrings.java` finds text right behind bytes that may be text
themselves, as a table's last address. Ghidra's search has it begin inside
those, and leaves it out.

## Classes

`VtableLabels.java`, in `bridge/cxx/`, puts a label where an object's vtable
pointer points, so that a constructor's C says whose table it sets:
`*param_1 = &io::File::vftable`.

`ClassTypes.java`, beside it, gives the classes what the C needs to name a
virtual call, `(*this->vtbl->postBootFirmware)(this)`:

- every method a vtable holds takes `this`: the demangler can't tell a
  static method by its name, and leaves it out of some;
- a class whose OSMetaClass registration gives its size gets a structure
  of that size, with `vtbl` first, a pointer to `C_vtbl`: a member per
  slot, named and typed as its method. A class whose own vtable the
  compiler left out has the slots of the classes deriving from it.

Only an empty structure is filled. A class of unknown size gets none at
import: the decompiler reads an offset past a structure's end as an index
(`this[0xaa].vtbl`), and how far its methods reach takes decompiling them.
Naming a member (`type field`) does that for its class alone, and gives the
structure that size and `vtbl`.

## Rust's literals

`RustStrings.java`, in `bridge/rust/`, gives each literal a string of its
own. They lie one after another with no NUL between them, and Ghidra has a
string only up to a NUL, split where something refers to it. Where one starts
and how long it is, is said by what uses it:

- a slice in the data: an address and a length;
- the code that takes the address: a constant close by, the nearest that ends
  where another literal starts, where code reads something, or where no text
  is. It is the length for a `&str`, twice that and one for a
  `fmt::Arguments`. Where both fit, or neither, what the other calls of the
  same function pass decides;
- a `match` that picks one, of which LLVM makes two arrays, of offsets and of
  lengths;
- a format string's template, which has each piece behind its length; it gets
  a label of its text (`fmt_port_{}_refused_…`);
- code that copies a short one: what it loads, and the rest as a number,
  whose bytes are those that follow.

Text that only its address speaks for is taken up to the next literal, or the
end of the text. Not every reference says that one starts: Ghidra also
follows a pointer that runs along a string, and refers to each character. The
code that takes an address has it, or its low bits, as a constant.

## XNU's dispatch tables

`Dispatch.java`, in `bridge/xnu/`, reads the tables XNU dispatches by:

- **External methods** (`ExternalMethods.java`): the calls that hand IOKit a
  table or an entry. Those of `IOUserClient2022::dispatchExternalMethod` are
  found by name; those of a base's `externalMethod`, virtual ones by its PAC
  discriminator or its slot, direct ones by name. What each is handed, for
  which selectors, is read in the decompiler's p-code (`CallValues`, in
  `bridge/code/`). A table
  counts only when every entry a selector picks reads as one: sizes within
  bounds, a handler in code, an entitlement that is text. Where a branch on
  the selector isn't read (a `switch`, a test of a bit), an entry that may be
  another's for the same selector is left out. Before that, a virtual call of
  `externalMethod` gets the method's prototype: a client passes most of its
  arguments on as they came, and the decompiler drops those of a call it
  knows nothing of.
- **System calls** (`SystemTables.java`), in a program with XNU's table of
  their names: `sysent` and `mach_trap_table` by their layout, as long as the
  names and with handlers alike where the names are, and MIG's subsystems by
  theirs, whose largest reply is that of one of their routines.

The handlers get names, comments and IOKit's prototype, the tables their
structures. What has any of them keeps it, and all of it is the analysis's:
`gd export` leaves it out.

In a kext out of a kernelcache `dispatchExternalMethod` has no name until
`sym copy` gives it one, so `sym copy` runs this pass again, in the same
transaction: one undo takes back both. `gd class external` reads the tables
when asked, not the comments: its rows have the selector and the checks as
fields to filter by, and follow a rename. Without the pass (`--no-recover`)
they lack the entries a virtual call is handed, as that call has no
prototype.

## A Linux kernel's types

`Kernel.java`, in `bridge/btf/`, reads BTF: the types that a kernel, its
modules and eBPF programs carry for the kernel's own use, where debug
information was stripped. Ghidra doesn't know the format (12.2). It gives
each function its prototype by name, and takes the types those lead to, all
of them: 3,000 of a kernel's 15,500 structures and unions, for one module
about as for the next.

A module's BTF goes on from its kernel's, by number: its own types start
where the kernel's end. So it says nothing alone, and something else with
another build's. `Btf.whole` tells: every number is a type's of the right
kind, and every name's place the start of one.

- What a module calls of its kernel gets a prototype, too, and is a function
  by that. `...` is one there, so calls of `_printk` show what they pass.
- What is written in assembly is `void f(void)` there, whatever it takes:
  `memcpy`, `__get_user_4`. `Silent.java` tells it from C that takes nothing
  by its code, which reads a register nothing has written; without its code,
  by its calls, which write one just before that nothing else reads, or read
  one just behind. Such a function keeps the prototype it has. Of
  the 34 such functions that 19 modules of a 7.3.10 kernel call it was wrong
  for one, `rep_stos_alternative`, which only patched code calls (December
  2026).
- A module built outside its kernel's tree (DKMS) has a second list,
  `.BTF.base`: the kind, name and size of each of the kernel's types it uses.
  Those are looked for in the kernel, and those it hasn't stay without
  members.
- A module's own types are all there, also those no prototype leads to: the
  structure that `container_of` finds is one.
- A structure's members are where BTF has them, bit by bit. Checked against
  a second reader of BTF on five programs of a 7.3.10 kernel (December 2026):
  their 11,000 named structures and unions are the same, but for two unions
  in each, to which gd adds the bytes their alignment takes.
- A structure without a name in another is part of it, as in C. In a union
  it is a type of its own, called by where it is: `device_u8`.
- A 32-bit x86 kernel's functions take three parameters in registers. BTF
  doesn't say which don't (`asmlinkage`): theirs are wrong.
- A function the compiler changed the parameters of (`.isra.0`,
  `.constprop.0`) isn't in BTF under that name, and keeps what Ghidra finds.

A file made to hurt has types in themselves, or a few that make billions of
members. gd counts how deep and how many, and opens the program without any,
with a note.

It comes after the analysis, which has no use for the types and took five
times as long with them ([Ghidra notes](GHIDRA.md#the-decompiler-and-types)).
Their members' names are in Linux's source; variables have none in BTF but
those there is one of per processor, which gd leaves out.
