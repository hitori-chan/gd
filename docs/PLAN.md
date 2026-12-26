# Plan

As of 2026-12-26 (gd 0.15.0).

**What gd is for sets what goes in it.** It is a command line for Ghidra:
it asks Ghidra, and prints what Ghidra knows in a form a shell can use. It
is no other decompiler:

- C that reads badly is Ghidra's to improve.
- A [recovery pass](PASSES.md) earns its place where an answer would be
  wrong or missing without it, not where the C would only read better.
- What runs or emulates the program is another tool's.

## Next

- With the types of a debug file the decompiler never settles a few large
  functions: ninja's `real_main` (9 KB) is not done after 100 seconds.
  Without its local variables it once was in 5, but other tries differ:
  find out what does it, then have `dec` try that when its time is over.
- Virtual calls in the C for a class of unknown size (a C++ binary without
  OSMetaClass registrations) have names once a member of it is named
  (`type field`); at import they'd cost its methods' decompiling.
- `diff images` pairs an image's functions by rules of its own, simpler
  than `diff prog`'s: on a stripped kernel half of them
  find no match. The matcher could take its functions from the file.
- Before a call is known not to return, Ghidra runs on from it into the
  function behind, whose reads then have references made of what was in the
  registers there: `MOV EDI, [RDI]  ; s_too_many`, or on MIPS another
  function's `gp`. They stay until that function is read again (`fn noret`
  of what it calls, and `--off`): `NoReturn` could take them away as it ends
  the call, and have that function's found again.
- In the cases of a switch gd found, `dis` has `[RBP + -0xc]` where the rest
  of the function has `local_14`: Ghidra looks for what is on the stack
  before those are read, and not again in a function that has variables.
- A patch or an `fn noret` taken back may leave Ghidra's mark on bytes it
  couldn't read as code missing; and with both in the same code,
  instructions that nothing leads to may stay read or unread, in no function
  (the `NOP` between two). The functions, their C and what returns are as
  before.
- The C of a function in Linux leaves out what only a static key or a fault
  leads to: `dec` says where that is, and doesn't show it.

## When someone needs it

- A kernelcache opened whole: Ghidra's loader reads one, but gd's commands
  are tested on a kext of it alone (`gd open --kext`).
- An image out of a dyld shared cache has its Objective-C classes and
  messages, but not the methods' and instance variables' types: those
  strings lie in libobjc's part of the cache, so `self` is a `param_1`
  there, and a method you rename leaves `class slots`. `gd open` could take
  out the strings an image's lists name. gd is checked on macOS 27.3's
  arm64e cache alone; older formats by made-up files, and an x86-64 cache's
  stubs go unnamed. Code there that only data refers to, and that ends in a
  jump out of the image, stays undisassembled; and `sym copy` names the
  string of a class's name `sel_…`, as if it were a selector.
- An external method's entry that a `switch` picks, or a pointer with
  bounds of its own (`-fbounds-safety`: RTBuddy's), isn't read.
- In an object file of 64-bit PowerPC's first ABI (big-endian), a function's
  name is on its descriptor in `.opd`. gd finds the functions and leaves them
  without names.

## Declined

| Asked for, or tried | Why not |
|---|---|
| running or emulating a function | another tool's work; `mem read` and `gd java` give a harness its bytes and addresses |
| older versions of Ghidra or the JDK | each has faults of its own to work around, and the [notes](GHIDRA.md) are checked against one |
| an MCP server, a query language | a call takes 8 ms, so the shell is the join |
| BinDiff for `diff prog` | gd [matches two builds itself](RESEARCH.md#matching-two-builds), with nothing to install or export |
| a command that starts a job and doesn't wait | the shell has `&`; what `timeout` cuts short [goes on](USAGE.md#long-commands) |
| a cap on what goes into a pipe | a cut goes unseen in `\| grep` |
| prototypes from `sym copy` | a mangled name doesn't say whether a method takes `this`, and a wrong one shifts every argument |
| parameters in a Go program for a processor other than x86-64 and arm64 | Ghidra has no calling convention of Go's there to put them in |
| Ghidra's own readers of kernelcaches and dyld shared caches | they take in the whole file, more than the heap holds, for the one part asked for |
