# End-to-end tests

gd against real Ghidra: a file and a test per subject, each in a scratch
workspace with a project, a bridge, `XDG_*` and `GD_PROJECTS_DIR` of its
own (`harness.rs`). A subject's phases run in order; a failing one is
reported and the rest still run. The source of each fixture in
`tests/fixtures` says how it was built; the compilers were clang and LLD
23.1, GCC 16.2, binutils 2.47, pahole 1.32, Rust 1.101 and Go 1.27.
[Contributing](../../CONTRIBUTING.md#test) has how to run them.

| Subject | Phase | Fixtures | Covers |
|---|---|---|---|
| `program` | `open` | `hello` (C, x86-64 ELF) | the first import: the project named after the directory, the alias, the default |
| | `second_program` | `hello` | a second alias, `--no-analyze`, `-d`, `status` with both |
| | `unsaved_writes` | `hello`, `shapes`, `pac.o` | writes kept over imports, a failed `--fresh`, room made for others, SIGTERM |
| | `cut_short` | `shapes` | an import that Ctrl-C or the bridge's death ends: no program, and the next `open` imports the file |
| | `goes_on` | `shapes`, `fat.o` | an import, one of a slice and an analysis that SIGTERM leaves: each ends in the bridge, and the next `open` waits for it |
| | `teardown` | | `proj rm` |
| `workspace` | `aliases_and_settings` | | `.gd.toml` found from a subdirectory, `use`, `ls`, `rm`, aliases |
| | `a_file_changes` | a copy of `hello` | two `open`s of one file at once: one program; the file written again, the same and changed: the note, and `--fresh` |
| | `dot_paths` | | a project path with a part starting with `.` refused before any JVM |
| | `from_elsewhere` | a repository whose settings name a program | `open` and `use` run none of it |
| | `fail_fast` | | a bad filter, a missing project or workspace: errors with no JVM started |
| | `prune` | copies of `hello` in a `projects_dir` of their own | `gd prune`: nothing without `--yes` and a terminal, kept what is open, holds work or isn't listed, a project left empty gone but not one with an archive of types, the log; which commands count as a use |
| `read` | `queries` | `hello`, `versions.so` | `fn`, `sym` (imports, exports), `str`, `xref`; list options, `--fields`, filters on fields rows leave out |
| | `addresses` | `hello`, `unreached.o` | `addr`, `name+off` targets, `mem read`; the calls in code the C leaves out |
| | `targets` | `targets.so` | overloads by their parameters, strings by their text, addresses as objdump and IDA have them; a name of several: said by a read, refused by a write |
| | `decompile` | `hello` | `dec` windows, `--grep`, `--no-locals`, `--out DIR/`; `fn mem`; `lvar ls`; `dis -C` |
| `bytes` | `raw_bytes` | made by the test | `--language`, `--base`: bytes with no format, again by `--fresh`; bad languages and bases |
| | `members` | the same | `xref to STRUCT.member`: reads, writes and addresses taken, through a pointer and in a global |
| | `layouts` | made by the test | `mem read --as TYPE`: structures, tables, enums, bitfields, a layout given inline, either byte order; nothing written by it |
| | `raw_search` | the same | `find bytes` with half-byte wildcards; `find str` in 8 bits, UTF-16 and UTF-32, any case |
| `search` | `sysregs` | made by the test | `find sysreg` by name and encoding, reads and writes, PSTATE fields; close names |
| | `constants` | the same, `switch.o` | `find const`: each `kind` of place, `-f 'kind = …'`, `--halves`, one added or compared with in two instructions, PowerPC's halves, unaligned data; a switch's case |
| | `switch_cases` | `switch.o` | `dec --case`: by number, enum member and character; shared labels, gotos |
| | `gaps` | the same | `fn gaps` with `padding`, one per function; `fn create` of several from stdin in one undo point; `fn get`'s `inside` |
| `write` | `mutations` | `hello` | every write and its output: tags (of functions and other addresses), comments, `lvar` (a comment through a rename, a type and a prototype), `type create` (C, expressions, `struct S;`), `type field`, `type apply` (calling conventions), patches; `cg`; undo names, undo and redo |
| | `project_lock` | `hello` | a project another process holds refused, its lock kept |
| | `binary_export` | `hello` | `patch export`: the imported file with only the patched bytes changed |
| | `odd_names` | `odd.o` | functions named like addresses, an import named `--off`: an address is the address, with a note; `export` and `batch` |
| | `narrowed` | `unwind.so` | a variable in a register given a shorter type; `export` and `batch` |
| | `export` | `hello` | `export` of one of each setting, `--analyze`, also one that Ctrl-C ends: the same settings and functions; `--fresh`, `batch`, `export`: the same file; an untouched program has none; what `--out` won't write over |
| `patches` | `patched_code` | `hello` | a patch that moves the instructions behind it, one over calls, one over an import's stub, one with a byte that stays; `patch rm`: the listing, the references and the C as they were; `fn noret` and `--off`, `sym rm` |
| | `patched_arm` | `vcalls_arm.o` | a patch of a word that is no instruction and of the constants behind the code |
| | `patched_back` | `again_mips.o`, `unwind_arm.so` | `patch rm` in a delay slot, in half a word, beside a switch's table, over a stub: the listing, the C and the data as they were |
| | `read_again` | `again_aarch64.o`, `again_thumb.o`, `again_mips.o`, `last_riscv64.o` | `fn noret` and `--off`: the code behind the call as the import had it, and the data; a call at a function's end |
| | `kept_behind` | `kept.so` (stripped) | the same with work of someone's in that code: comments, a tag, a type, a function removed; and said of a caller that never returned already |
| | `patched_ways` | `kept.so` | patches, `fn noret`, functions removed and made, in any order and taken back: code, references, variables and `export` are what they were; a call that never returned, gone; a loop without a way out; code in fill |
| | `patched_parts` | `win_aarch64.dll` | the same where functions have parts elsewhere, gone to by a register: a patch in such a part, in the register and over a return |
| | `patched_slots` | `slots_mips.o`, `slots_riscv64.o` | the same on MIPS: a patch in the delay slot of a call and of a jump, and one before a switch that is no instruction; on RISC-V, where calls are by a register |
| `assembler` | `assembled` | `ports_x86.o`, `vcalls_arm.o`, `again_aarch64.o`, `again_thumb.o`, `plain_powerpc.o`, `ports_arm.so` | `patch asm`: the bytes LLVM reads as the text, where Ghidra leaves bits open; one it may have wrong refused; one it never comes to an end with, stopped by Ctrl-C; PowerPC's NOP |
| | `named` | `unwind.so`, `targets.so` | `patch asm` with names: a function's; an import's without a stub, one of several, and a number in octal refused |
| `cxx` | `cxx_classes` | `shapes` (stripped C++) | classes and bases from RTTI, `class slots`, x86-64 virtual calls |
| | `virtual_calls` | `vcalls_*.o` | those of ARM, Thumb, MIPS and RISC-V, which clear the target's lowest bit first |
| | `one_name` | `twins`, `twins.exe` | two files' classes of one name: rows for each, whose field it is, and a note |
| | `rtti_elsewhere` | `rtti.dll`, `rtti32.obj`, `rtti_macho.o` | the same from Microsoft's RTTI, 64-bit and 32-bit, and Mach-O's; labels where vtable pointers point; `ltmp0` no function's name |
| | `rtti_static` | `statics` (stripped, static) | classes where the C++ runtime has no symbols; second bases' slots; a class without a vtable |
| | `rtti_places` | `places.so`, `places.dll` | the base a second vtable is for beside an empty one, by its own vtable, by its being there once, or as another library's; none beside a virtual one |
| | `arm64e` | `pac.o` | authenticated vtable loads, PAC discriminators, `movz`/`movk` constants |
| | `recovery` | `recover.o` | each recovery pass, and `--no-recover` |
| | `iokit` | `iokit.o` | OSMetaClass registrations (bases, sizes), methods of other images, qualified calls, the class structures and their vtables |
| | `external_methods` | `dispatch.o` | external method tables: both forms, picked by a `csel`, a bound, a branch; names, comments, types, `class external`; what the user set kept, none of it in `export` |
| | `system_tables` | `systables.o` | a kernel's system calls, mach traps and MIG routines, among tables that look like them |
| `ports` | `relocations` | `ports.obj`, `ports_x86.o`, `ports_la64.o` | relocations Ghidra's loaders leave: applied, or named by `open`, `info` and `dis`; a patch over one: listed, kept by the analysis, reverted, exported |
| | `got_loads` | `got_a64.o`, `got_rv64.o`, `got_arm.o`, `got_mac.o`, `got_mac64.o` | object files' reads of the GOT they don't have yet; a Mach-O function that is one relocated jump |
| | `split` | `ports_x86.so` | `call next; pop eax` at a function's start; `xref to` a global by way of the GOT |
| | `pointed_to` | `ports_arm.so` | functions only a relocated pointer reaches; a stub that is a switch's case |
| | `by_words` | `tables_thumb`, `tables_x64`, `tables_mips`, `tables_ppc64`, `tables_x86`, `tables_arm`, `tables_thumb1`, `behind` | static programs without unwind tables: functions that words in data name; a switch's cases, labels and addresses inside functions, which are none; functions Ghidra cuts at a `push`; the same of `tables_x64` as a raw image, and of `behind`, where a table of functions follows a switch's; a string behind a table; MIPS's stores of a word's parts |
| | `stubs` | `ports_rv64.so`, `offsets_riscv64.so` | calls of imports by RISC-V's stubs, one only tail calls reach; addresses without `ram:` |
| | `unread` | the three libraries | `fn gaps` in bytes never disassembled, `fn create` of them, ARM and Thumb |
| | `alone` | `alone`, `alone_arm`, `alone_ppc64` | functions nothing refers to, and code that only looks like some: a handler, a computed jump's cases, an interpreter's labels; constants behind ARM code, numbers that are addresses by chance; a PowerPC prologue behind a call for more stack; returns behind a store at address 0; an image that ends where the address space does |
| | `threaded` | `threaded_x64`, `threaded_masked`, `threaded_looped` | an interpreter whose 70 instructions each end with a jump by the one table; one of 64, which Ghidra reads itself; one whose 64 go back to one jump |
| | `checked` | `checked.o` | `-O0` switches without unwind tables: every case |
| | `unchecked` | `unchecked` | switches with no check of the index and no unwind tables, bounded by the symbols, their tables one behind the other: every case, and none of the other's |
| | `crash` | `crash` | a program that writes to an address never there, to crash: no register |
| | `tails` | `tails.so`, `tails.exe` | Thumb: a function two others jump to, a veneer, calls through the library's own PLT by name and by address, code that never comes back and the constant after it, methods only a vtable has |
| | `tails_mips` | `tails_mips.so` | strings of a library's first page, a call's delay slot, a call that a patch sends elsewhere |
| | `tails_ppc64` | `tails_ppc64.so` | 64-bit PowerPC (ELFv2): functions with two entries, r2 after a call by a stub; one removed, through another analysis; code nothing refers to |
| | `vectors` | made by the test | raw Cortex-M: functions from the vector table, Thumb pointers and an odd ADDR; the note where nothing is found |
| | `registers` | `registers.bin` | a raw image's device registers: both of two writes, every read, in the C and in `fn mem`; its RAM, which is no device |
| | `registers_behind_ram` | made by the test | registers behind that RAM, far from the program |
| | `miswritten` | `undefined_riscv64.o`, `undefined_powerpc64le.o` | a store's offset, the TOC's loads |
| | `fatal` | `fatal_riscv64.o`, `fatal_x86_64.o` | functions that end in a call that never returns: by unwind tables whose relocations Ghidra writes as 0, and before padding; half of an address, which is no reference |
| `unwind` | `unwound` | `unwind.so` | functions the unwind tables alone name, one a tail call through the GOT took in, a call that doesn't return, a switch with no check of its index; `fn gaps --handlers` |
| | `unwound_arm`, `unwound_pe` | `unwind_arm.so`, `unwind.dll` | the same by 32-bit ARM's table and a PE's: Thumb, constants after the code, a veneer to a PLT entry, a pointer typed by its symbol's size |
| | `windows` | `win_i686.dll`, `win_x86_64.dll`, `win_aarch64.dll`, `win_aligned.dll`, `win_arm64x.dll` | functions with no entry in a PE's table, those behind another that jumps to them, ends at calls that never return, parts moved away, with an entry and without, a second table of x64 code, entries with impossible ends; a tag on an import |
| | `never_returns` | `win_x86_64.dll` | `fn noret` and `--off`, prototypes that say so in five ways: where the callers end, what follows from it, undo, another analysis, `export` and `batch` |
| | `unwound_parts` | `parts.so` | a function to its entry's end: cases that look like functions, a trap after a call that returns, one that a single jump leads to, one that is a jump to the next; who never returns: not `complain`, which one function ends in a call of and another goes on after, also after `fn noret` and `--off` |
| | `unwound_cold` | `cold.so` | functions gcc cut in two: a switch whose first case is far away, jumps into the middle of a part and back, one a condition leads to; the options of an analysis are the user's again after it |
| | `unwound_pads` | `pads.so`, `pads_sym.so`, `pads.debug` | a part that starts where the unwinder goes, stripped and with the symbols of a debug file |
| `linux` | `kernel` | `kernel_x86_64.o`, `kernel_terse.o` (no files and lines), `kernel_aarch64.o` | Linux's tables (warnings, static keys, faults) and sizes of symbols: whose code is whose, a warning's C and the arguments its message asks for, what `dec` says it lacks |
| | `linked` | `kernel_linked` | a linked kernel whose returns are jumps: what does nothing isn't a thunk; calls through a register, by thunks with two names |
| | `variants` | `plain_*.o` | PowerPC, 68000 and 32-bit RISC-V files that name no variant, and three that do (e500, ColdFire, Andes): the language each is loaded as |
| | `undefined` | `undefined_*.o`, `undefined_win*.obj` | variables an object file leaves undefined, on eight processors and Windows: each place by its own name; the program's bytes and hash are the file's |
| | `prefixed` | `prefixed.o` (prefixed.s) | Linux's `__pfx_f` and `__cfi_f`, the room before `f`: labels; a `.quad key - .` |
| | `btf` | `btf_module.o`, `btf_outside.o`, `btf_plain.o`, `btf_kernel.btf`, `btf_vmlinux.o`, `btf_big.o`, `btf_i386.o`, `btf_bpf.o` (btf.c) | a module's types and prototypes with its kernel, another one, and none; one built outside the kernel's tree, and one without BTF; functions in assembly; `container_of`; types in themselves; bit fields on a big-endian processor; an eBPF program's, its helpers and what it calls of its kernel; none of them in an export; a compressed module |
| `golang` | `tables` | `goclient` (stripped arm64 Mach-O, Go 1.27) | the tables of a Go newer than Ghidra knows: names, types, fields' tags; none of it in `export` |
| | `types` | `goclient` | every type as `export` writes it, read into an empty program (`types/There.java`): the same type |
| | `prototypes` | `goclient` | parameters from the stack check, from the trace record, none |
| | `reads_as_source` | `goclient` | the C: arguments, the stack over calls, calls that never return; a caller's `loc` |
| | `whole` | `goclient` | calls of the scheduler, which come back: `mcall` never returns by its own code; no function made of a part of one |
| | `resumed` | `go_386` (assembly) | where a function goes on that has recovered from a panic, on a processor Ghidra has no labels there for |
| | `every_processor` | `pclntab_arm`, `pclntab_mips`, `pclntab_riscv64`, `pclntab_386` | Go's table of functions in each of its four versions, on processors Ghidra reads none of it for: those nothing refers to, one that never returns by its name, the build ID, a text |
| `rust` | `literals` | `literals.so` | literals with no NUL between them: by the length in the code, a table of slices, the arrays of a `match`, a format string's template; none of it in `export` |
| | `again` | `literals.so` | analysed again: the same, but for data with a type someone gave it |
| | `copied` | `literals_arm64.so` | the same on arm64, and one the code copies |
| `objc` | `names` | `objc.o` (arm64, with selector stubs) | `-[Store save:]` both ways, an instance's and a class's method of one selector, categories |
| | `sends` | the same | `xref to` and `find calls` of a method, a selector and a method of another image: through a stub, `objc_msgSend`, `super`; the receiver's class; `--args` |
| | `graph` | the same | `cg` through messages, `maybe`, `targets` |
| | `classes` | the same | `class ls`, `get`, `slots`, `fields` from the metadata |
| | `messages` | `variadic.o` | the C's messages, members by name, one at an offset the runtime sets, an answer in `s0`, `objc_retain_x8` |
| | `variadic` | the same | calls of variadic functions on Apple's arm64, whose arguments are on the stack: known ones, messages, one given its prototype; `say` for `_say` |
| `code` | `accesses` | `access.o` | `find c`, `find calls --args`, `class fields`, `fn mem --depth` and `--via`, `xref to` memory; the C kept over writes, an undo and a new bridge |
| | `endless` | `endless.so` | a function Ghidra's decompiler never ends with: `find c` and `xref to` a member, whose rows say whose C they are from, `dec`, again after a write; no note for one it settles, or for a row of another function |
| | `outlined` | `outlined`, `outlined_unwind`, `outlined_once` | code a compiler outlined, in its place in the C: also twice in a function, with a jump back into it or to what a register says, or called once; functions that are but a jump to some stay calls, and what only looks like such code |
| `memory` | `x86`, `arm64`, `riscv` | `offsets_*.so` | `xref to '*($p + N)'` for 60 offsets, each touched in a way of its own (past 4 KB, loops, choices, copies, reads nothing uses): the one function that does, and no other |
| | `by_index` | `offsets_aarch64.so` | what an index alone reaches: counted, listed with `--all`; `fn mem`'s `unused` and `call`, several functions with an import among them |
| | `globals` | `globals_x86_64.so`, `globals_aarch64.so` | tables side by side: loops down from the next one's address, one after another, an index from -1, a difference, one of two |
| | `indexes`, `made` | `indexes_*` | an index of few bits, in sixteen shapes: every element it leads to without `--all`, by its address alone too, and none beside them; the table itself has the function, on ARM and AArch64 |
| | `merged` | `merged.o` | reads the C has as one, a vector's store it has as words: a row at each instruction; an address only its members are read by, which isn't taken |
| `images` | `fat` | `fat.o` (x86-64 and arm64e) | a universal Mach-O: `open --arch`, its first slice without it, an architecture it lacks |
| | `kernel_addresses` | `high` | 64-bit kernel addresses quoted short |
| | `kext` | `kc_new` (a kernelcache of a kernel and three kexts) | `open --kext`: by bundle id or its last part, close names, its stubs and vtable through the cache's chained pointers |
| | `sym_copy` | `kc_new` | `sym copy` from the file and from a program: calls, slots, a name set by hand kept, one undo |
| | `sym_copy_client` | `kc_new` | the external methods of a kext whose call of the kernel had no name: read by `sym copy`, one undo |
| | `diff_images` | `kc_old`, `kc_new` | `diff images`: the images, one's functions, by file and by alias, with no bridge |
| | `shared_cache` | `dsc` and its subcaches (three images) | `open --image`: by its path or the last part of it, a local function's name from `.symbols`, chained pointers, a missing subcache, a tail call out of the program |
| | `shared_names` | `dsc` | `sym copy` from a dyld shared cache: stubs, a branch island, a selector's stub, a shared slot; an Objective-C class and a category whose names lie outside the image, a message through the cache's stub, what a runtime function gives back |
| `diff` | `copies` | `hello`, twice | `diff data`, `diff fn` |
| | `two_builds` | `ring1`, `ring2` (a stripped library, and a later build of it) | `diff prog`: each kind of row, the answer kept and found again after a write; `diff addr`: each `how` but `slot`; `export --for`, run on the other build; `diff fn --depth` |
| | `edits` | `edits_*` (i386, RISC-V and Thumb; a later build of each) | `diff prog`: one instruction edited in a function is `changed`, every address moved is not |
| | `imports` | `cold.so`, `parts.so` | what each takes from others, functions and data: once in `sym ls`, counted by `info`, what one has alone in `diff prog`; `sym ls --all` |
| `bridge` | `wire_contract` | | the client's commands are exactly the bridge's `help`; error codes and tips |
| | `security` | | the owner-only endpoint file; a request without the token refused |
| | `batch_and_formats` | `hello` | `batch` (stdin, `--keep-going`), the formats |
| | `interrupts` | `hello` | Ctrl-C cancels gd's own job, not another client's |
| | `a_start_goes_on` | `hello` | a gd killed while its Ghidra starts: the next one waits for that Ghidra |
| `gui` | `install` | | `gui install` over its own and never over another's; `doctor`'s row |
| | `served` | `hello`, `shapes` | a project another Ghidra has open and serves (`gui/Holder.java`, headless, with the class the plugin runs): reads, each side's writes seen by the other, one undo, no save unasked; `close`, `proj rm`, `rm` and `--fresh` refused, the process alive; a plugin of another build |
| | `uninstall` | | gd's files only |
| `script` | `scripts` | | `script run` (compiled, cached, relative paths), `--expect` |
| | `java` | `hello` | `java`: rows, an object, text, stdin, a file with `args`; errors by line, with tips; one undo, a rollback; Ctrl-C in a loop that never checks |
