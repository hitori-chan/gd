# Ghidra notes

What Ghidra 12.2 does that its documentation doesn't say, found while
writing gd. [Architecture](ARCHITECTURE.md) says how gd uses it.

- [Imports and saves](#imports-and-saves)
- [Symbols and names](#symbols-and-names)
- [Analysis](#analysis)
- [Code and flows](#code-and-flows)
- [The decompiler and types](#the-decompiler-and-types)
- [The GUI and modules](#the-gui-and-modules)

## Imports and saves

- **Import**: `ProgramLoader.builder().source(f).project(p).name(n)
  .monitor(m).load()`, then `LoadResults.save()` and `close()`.
  `GhidraProject.importProgram` is deprecated for removal.
- **Language**: an `.opinion` may leave several of a processor's variants,
  each "preferred", and the loader takes the first of a set. gd [asks for the
  ordinary one](PASSES.md#the-processor).
- **A relocation of status `PARTIAL`** (MIPS's `HI16`, or its `GOT16` of a
  local, waiting for their `LO16`) has no bytes and a length of 0, though the
  loader writes there: it is four bytes long.
- **Save** works on the open program, and is refused while a transaction
  is open.
- A save empties the undo history (`setChanged(false)`), in the GUI too.
- `CParser` and `DataTypeParser` open transactions of their own, named
  "Parsing": run them inside a named one.
- Check a signature with `javap -cp <jar> <class>` before using it
  (`Base.jar` has most of `ghidra.app.util`).

## Symbols and names

- `FunctionManager` has no lookup by name: `Resolve.functionsNamed` uses
  the symbol table.
- 12.x removed `SymbolType.EXPORT`; ELF exports come from `.dynsym`.
- The Mach-O loader keeps the mangled name as a secondary label next to
  the demangled primary symbol. Demangled names: `Names.qualified(d)`;
  `getNamespaceString()` includes the object and its parameters.
- **Symbols before an address**: `getPrimarySymbolIterator(a, false)` starts
  at the program's last symbol and goes down to `a`. Give it the set
  `[lo, a]`.
- `SymbolTable.scanSymbolsByName` leaves out external symbols and the names
  thunks take from them; those are in `getExternalFunctions()`.
- `DecompiledFunction.getC()` prints names through a transformer that makes
  `:` a `_`; the markup's tokens have them as they are.
- **A debug file's symbols** (`ExternalDebugFileSymbolImporter`) come with
  a byte of data where one is a label, as `f.cold` is, and what is data
  nothing disassembles: `Unwind.read` does where the unwind table has
  code. They are copied by address in the made-up block `EXTERNAL` too: an
  import with no type (`__gmon_start__`) loses its name. The demangler
  makes a function wherever such a name is on code.
- References from addresses outside memory (Ghidra's "Entry Point") are
  metadata, not code.
- A function may start outside memory: `getFunctions` leaves it out, and
  the decompiler names a call there by it, not by a label.

## Analysis

- **Analysis** runs inside a program transaction, on a thread that isn't
  Swing's.
- **Repair after a call that never returns**: `FindNoReturnFunctionsAnalyzer`
  clears what follows it by `ClearFlowAndRepairCmd`, which walks on from
  each caller to all the code it reaches, through calls too, and stops only
  at named functions and `AutoAnalysisManager.setProtectedLocations`. In a
  stripped program that is most of the code, for each such call: Git's
  `die` took more than ten minutes. `ProgramCmds.settle` protects every
  start the unwind tables have (`UnwindTable.known`) before each run, which
  forgets them: git takes four minutes in all, with the same functions in
  tar, readelf and bash. It then reads again what the code before what it
  cleared leads to: from a NOP left behind the call that is all of it, as a
  function of its own, for which the one it was in goes. `NoReturn.end` has
  such a NOP cleared too. Any other code left beside what it cleared becomes
  a function as well: `Returns.clearing` takes away those nothing goes to.
- **What starts analysis**: a program's `AutoAnalysisManager`, once there is
  one, queues some for each change made to it, and `ClearFlowAndRepairCmd`
  runs what is queued. It has variables on the stack made again, without
  their comments. `Returns.alone` holds it off: `scheduleWorker` without
  `analyzeChanges`, and `cancelQueuedTasks` in the worker, as changes made
  just before are queued when that begins.
- **Constant propagation** (`SymbolicPropogator`) goes on at each target of
  a computed jump with a copy of its state, at every arrival, and a copy
  grows with each target still to go to. An interpreter's loop of 226 cases
  (CPython's) made 25,000 copies 30,000 deep: more than 8 GB. `Cases` turns
  the references of such a jump into plain ones, which it doesn't follow,
  and runs it on that function with a set of addresses that has the jump
  once. `xref` says `computed_jump` of both.
  It runs on several threads, and what it makes of a register nothing sets
  depends on which is first: of 25 imports of one PowerPC library 12 lacked
  one to three wrong references the others had. Compare within one import.
- **Shared returns**: `SharedReturnAnalysisCmd` makes a function of where
  a jump goes past another function's start. Of a jump with several
  targets it means to take none, but takes the first (its `break` leaves
  the inner loop only): a switch's first case is made a function, in every
  analysis again. `Passes` turns that off after the first pass. A jump to a
  function becomes a call only as the function is made: `Followed` does it
  for code read later.
- **Call Convention ID** decompiles every function in every pass of the
  analysis, and waits a minute for one the decompiler [never ends
  with](#the-decompiler-and-types). `Passes` has it run
  once, when the functions are what they stay, for ten seconds a function
  at most; ninja took 221 seconds with debug information, now 72.
- **Go**: Ghidra's Go analyzers share one `GoRttiMapper`, kept in
  `TransientProgramProperties` for the analysis: the first one put there
  is the one they use. 12.2 reads Go up to 1.26. A language's
  `PrototypeModel`s are shared by every program of it.
- `CallFixupAnalyzer` sets fixups by name while it analyses, for functions
  in memory: one named later, or outside memory, has none until somebody
  sets it.
- x86's fixups lack the retpoline thunks of `rsi` and `rdi`, and those of
  `__fentry__` and `mcount` leave the call's return address on the stack
  (12.2). `SpecExtension` adds fixups to a program, which keeps them; a
  decompiler that is open already has to be opened again.
- `CallFixupAnalyzer` keeps its list of names from the first program of a
  processor that it sees in a process, for all the others: a program's own
  fixups are to be set on its functions.
- Ghidra's call fixup for `_objc_retain_x8` and its like returns `x0` as it
  was; the object is in the register the name gives. `Prototypes` replaces
  it.
- `PseudoDisassembler.isValidSubroutine` refuses code with a jump to the
  next instruction, as PowerPC's atomic reads have (`bne- .+4; isync`).

## Code and flows

- An instruction's flow is what an override says: `pop {r11, pc}` is a
  computed jump until Ghidra's ARM analysis overrides it. Of a call
  overridden to end its function `getFallThrough` and
  `getDefaultFallThrough` are null; `getDefaultFallThroughOffset` stays,
  past MIPS's delay slot.
- What Ghidra lays out of `.eh_frame` refers to the functions by
  `INDIRECTION`, a flow by its type: ask where a flow is from.
- A signature override at a call (`HighFunctionDBUtil.writeOverride`) is a
  label `prt_…` in the function's namespace `override`: no name of the
  code there.
- Pcode may load from the space of constants, which is the number itself
  (PowerPC's `rldic`): `Registers.reads` tells. MIPS's `swl` and `swr`
  load the word they store a part of.
- **eBPF**: code calls the kernel's helpers by number, which are functions in
  a space of addresses of their own, `syscall`, and not in a block that runs.
  `eBPFSyscallAnalyzer` gives a helper its prototype if it has no name, but
  the loader names them all (12.2). A call of a symbol of another file is
  marked as applied, and goes to itself.

## The decompiler and types

- **Decompile**: `DecompInterface.decompileFunction(f, secs, monitor)`;
  the C comes from `DecompileCmds.c(dr)`, never `getC()`.
- **It never ends with some functions** (12.2) when they have the types of
  debug information: ninja's `real_main`, `tests/fixtures/endless.cc`. Its
  rule `ptrarith` takes `p + i`, with `p` a pointer into a structure, for
  `&p->member + (i - 16)`; its rule `ptrsubundo` finds no such member and
  makes it `p + i` again. That stops once the types have changed seven
  times (`typerecovery_exceeded`), unless the decompiler has started the
  function over, as for a call of what never returns that it finds by a
  pointer: `Funcdata::clear` leaves that mark set, and with it `ptrarith`
  gives what it makes a type at once, so neither rule is ever done. gd's
  `Decompiler` starts a second process without `ptrsubundo` after five
  seconds, beside the first, and takes the C of whichever is done.
  Afterwards such a function gets its second after one second, whose C
  counts once the first has had five, or four times as long.
- **Side by side, the first questions race** (12.2): readers share a lock,
  and `SettingsDBAdapterV1.initNameMaps` fills the names of settings at the
  first of them, after an undo again. A second decompiler finds them half
  read: it fails with a `NullPointerException`, once in 90 times for a
  program of nine functions, or sees no setting. `Decompiler.ready` asks
  first, alone. A decompile that Java failed, not the decompiler, is tried
  once more.
- **A function marked `inline`** is in place in the C of its callers, each
  time if its code is a straight line that returns. One that calls or jumps
  on is there once a function, and further calls say "Could not inline
  here", without the registers it reads; one that ends with a jump by
  register ends the caller there. A call fixup has none of this. Each
  function in place has a line above the C.
- **A thunk has the marks of what it jumps to**: `isInline` and
  `getCallFixup` are the other's.
- **A program's call fixups** (`SpecExtension`) go to the decompiler's
  process as it starts; one that runs keeps those there were. Each
  `addReplaceCompilerSpecExtension` reads all of them anew.
- **A rule of the decompiler is turned off** with its option `togglerule`,
  which `DecompileOptions` has no field for: `Decompiler.Without` writes it
  behind the others.
- **A global in p-code** has no LOAD or STORE, and not always the address of
  the instruction: a read may stand where the function starts, and one
  write be two. A write of a part of it is `g = CONCAT13(3, g)`, with a read
  of the rest that no instruction does (`CCode.parts`). Volatile memory is
  read and written by a CALLOTHER of the decompiler's own (0x10000001,
  0x10000002), whose first input is the address, one byte wide.
- The decompiler forgets its types before each function and asks for those
  it needs again, with all that they lead to: a function of a Linux module
  takes 0.15 s with the kernel's types in the program, whether it uses them
  or not (12.2). Types nothing in the analysis needs are best added after it.
- **Where a switch goes**, as `JumpTable.writeOverride` has it, are labels in
  a namespace of the function, at the jump and each case. The decompiler
  dies of one it doesn't come to (12.2: the jump was patched, or is behind a
  call that never returns), whatever the function; `CasesAway` takes them out
  of the way meanwhile. They go with a function that is removed, also when it becomes a
  thunk, as `fixupFunctionBody` makes one of nothing but a call.
- **The assembler** takes an instruction's shortest encoding. On x86 a `CALL`,
  `JMP` or `PUSH` of a number so gets the prefix 66h, by which it goes to, or
  pushes, 16 bits: Ghidra shows the whole address, a processor goes
  elsewhere. `NOP dword ptr [RAX]` becomes a `prefetchnta`, which Ghidra
  shows as the same, and `FS:[0x28]` a place near the code. `X86Bits` has
  the others taken.
  `f3 a4` and `f2 a4` are both `MOVSB.REP` to it.
- **Names in the assembler's text** are any symbol's of that name, in any
  namespace, the EXTERNAL block's too, which no file has: `CALL puts` went
  there, and of two methods to either. A number with a 0 before it is octal,
  so an address as `dis` shows it, `00101173`, is another. `Operands` finds
  the place that is meant, or refuses.
- Where the definition of a processor doesn't look at a bit, the assembler
  writes 0 (12.2): of ARM's `ldaxr`, `stlr`, `smulh`, `rev16`, Thumb's
  `clz`, `rbit` and `it`, and of most AVX instructions without a second
  source (`VMOVDQU`), that makes another instruction or none, though `dis`
  shows the text again. Thumb's `push.w` gets the bits of `stmia.w
  sp!`. `OpenBits` has the bits each class needs, found by reading 26,000
  instructions with LLVM; one whose open bits it doesn't have is refused.
  `X86Bits` fills x86's, compared so on 15,000. Of AVX-512 the assembler
  refuses half itself, and `dis` shows `vpcmpneqd` as `VPCMPEQD`.
- The assembler can take long over one line (seven seconds over ARM's
  `vld4.8 {d14[],d15[],d16[],d17[]},[r1]`), and has no monitor. `Encoding` asks one
  at each step of its search.
- The names of a program's calling conventions are read when one is first
  asked for, also after an undo, and other threads may look before all are
  there (12.2: `CallingConventionDBAdapterV0.populateCache`, under a shared
  lock). A `__thiscall` method that so finds none has no `this` until the
  program is opened again; of 2000 tries with 8 threads 158 went wrong. gd
  asks for one before each request (`Programs.conventions`).
- An empty structure (a class the demangler made) has length 1 and
  `isNotYetDefined()`: grow it from 0. As a member it takes that byte, unless
  it is in an array of length 0.

- **`CParser`** reads past what C says of a layout: `packed` of a structure,
  `aligned` of anything (12.2). `Attributes` takes both out of the text and
  sets them on the types. A type without a name it calls `_union_2`, from 1
  again in each parser, and stores it over the program's of that name:
  `type create` has it count on.

## The GUI and modules

- In a GUI, `AutoAnalysisManager.waitForAnalysis` calls itself without end
  for a program no tool shows; `startAnalysis` runs what is queued.
- A new plugin loads by itself into a project window whose tool was saved
  before only when it is `RELEASED` and of a package that tool has:
  `GdPlugin` is of Ghidra's own "Utility".
- Every directory in the settings' `Extensions/` is a module Ghidra loads;
  `extension.properties` only makes it an extension. gd's has none: of an
  extension's plugin each CodeBrowser asks at every start ("New extension
  plugins detected"), also of one it can't run, until that tool is saved.
- That module is on a headless bridge's class path too. The bridge's own
  classes win, whatever the module's build: `bin/main` comes before every
  jar.
- Ghidra's settings dir is `$XDG_CONFIG_HOME/ghidra/ghidra_12.2_PUBLIC`, but
  `USER-ghidra/…` in one outside the account's home (`Ghidra::settings_dir`).
