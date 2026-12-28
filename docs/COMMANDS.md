# Commands

Every gd command: what it does, its options and the fields of its rows.
`gd help COMMAND` prints the same options, and [Syntax](SYNTAX.md)
explains what they share: the global options, targets, filters, formats.

Most examples come from an arm64e kext (a macOS kernel extension) in two
builds, so an address may differ from one to the next. They are piped
(compact rows: the address, name, size and value bare, the rest
`key=value`); on a terminal the same rows print as a table.

| | Command | For |
|---|---|---|
| [Programs](#programs) | [open](#gd-open), [info](#gd-info) | open a binary, a kext or a cache's image; its summary |
| | [ls](#gd-ls), [use](#gd-use) | the workspace's programs; its default |
| | [save, close, status](#gd-save-gd-close-gd-status) | save one; stop a project's bridge; the bridges that run |
| | [rm](#gd-rm), [proj](#gd-proj), [prune](#gd-prune) | delete programs, projects, or what nothing needs |
| [Code](#code) | [dis](#gd-dis), [dec](#gd-dec) | assembly; C |
| | [fn](#gd-fn), [class](#gd-class) | functions, and their memory accesses; classes and their vtables |
| | [xref](#gd-xref), [cg](#gd-cg) | references; callers and callees |
| | [addr](#gd-addr) | what is at an address |
| [Data](#data) | [mem](#gd-mem) | memory blocks; bytes and typed values |
| | [sym](#gd-sym), [str](#gd-str), [type](#gd-type) | names; strings; types |
| | [find](#gd-find) | text, bytes, constants, instructions, calls, lines of C |
| [Annotations](#annotations) | [lvar](#gd-lvar), [cmt](#gd-cmt), [tag](#gd-tag) | local variables; comments; tags |
| | [patch](#gd-patch) | patches, and the patched binary |
| | [undo](#gd-undo), [export](#gd-export) | take writes back; write them as commands |
| [Tools](#tools) | [diff](#gd-diff) | compare functions, data, programs, kernelcaches |
| | [java](#gd-java), [script](#gd-script), [batch](#gd-batch) | Java in Ghidra; Ghidra's scripts; many commands in one go |
| [Setup](#setup) | [cfg](#gd-cfg), [doctor](#gd-doctor), [setup](#gd-setup), [gui](#gd-gui), [help](#gd-help) | settings; checks; a Ghidra; the GUI plugin; help |

## Programs

### gd open

Import a binary into the workspace's project, or open a program. The
first time, Ghidra analyses it and gd runs its [recovery
passes](PASSES.md); the program is recorded in the
workspace (`.gd.toml`).

```text
gd open [FILE | ALIAS] [--arch ARCH | --kext BUNDLE | --image IMAGE] [--name ALIAS]
        [--no-analyze] [--no-recover] [--analyze] [--fresh]
        [--language ID [--base ADDR]] [--btf VMLINUX]
```

| Option | Meaning |
|---|---|
| `--name ALIAS` | the alias in `.gd.toml` and the program's name in the project (default: the file's name without its ending, or with it where another file has that: `tool`, `tool_so`) |
| `--arch ARCH` | a fat Mach-O's slice to open (`arm64`, `x86_64`, `arm64e`, …; any case) |
| `--kext BUNDLE` | a kernelcache's kext to open: its bundle id, or the last part of it (`com.apple.AGXG15C`, `AGXG15C`; any case) |
| `--image IMAGE` | a dyld shared cache's image to open: its install path, or the last part of it (`/usr/lib/libobjc.A.dylib`, `libobjc.A`, `QuartzCore`; any case) |
| `--no-analyze` | import without analysis |
| `--no-recover` | skip the recovery passes after analysis, and the relocations before it |
| `--analyze` | analyse an existing program again (and run the passes) |
| `--fresh` | import the file again, replacing the program. What you set in it goes into a file first, and a note, with `-q` too, has the `gd batch` that sets it again; when it can't be read, nothing is replaced |
| `--language ID` | the Ghidra language to load it as, not the one the file names: `ARM:LE:32:v8`, or with a compiler `x86:LE:64:default:gcc`; a part of one (`mips`) lists those with it. Without it a 32-bit PowerPC, 68000 or RISC-V file is loaded as the ordinary processor's unless it says it is for an e500, a ColdFire or an Andes |
| `--base ADDR` | load FILE as raw bytes at ADDR |
| `--btf VMLINUX` | read a Linux module's types and prototypes, which go with its kernel's: the `vmlinux` it was built with, or `/sys/kernel/btf/vmlinux` for one of the running kernel. The next `--fresh` import uses the same, if it is still there |

Without FILE it opens the `-d` program, else the workspace's default.
Opening a file an alias already names opens that program; an alias with
`--name` imports its file once more, under the other name.

A program is made of one file, or one part of it, as that was then:

- When the file has changed since, a note says so, with the `--fresh` that
  imports it again. gd looks at the file's size and time; if either has
  changed, it reads the file and compares its hash.
- A program of that name in the project that was made of another file, or
  another part, is an error: `--name ALIAS` imports this one beside it. Of
  one gd didn't import the hash tells here too; a note says so if it has
  none.
- A second `gd open` of a file that is just being imported waits, and opens
  what the first one made; also when a `timeout` ended the first one, whose
  import [goes on](USAGE.md#long-commands).

```console
$ gd open AGXG15C_1483.macho --name kext
[gd] kext = AGXG15C_1483.macho in .gd.toml
imported kext: AARCH64:LE:64:AppleSilicon, 2713 functions; recovery: 14 functions added, 129 joined, 13 removed, 19 jump tables
```

A firmware image that is only bytes needs its language and where it
runs. Ghidra finds little code in one by itself: `gd fn create ADDR` at
the entry points starts it off. `--fresh` loads the file as it was
loaded, unless told otherwise.

```console
$ gd open fw.bin --language ARM:LE:32:Cortex --base 0x8000000
```

**A Linux kernel, a module or an eBPF program** has the types of its
functions, structures and all in a section of its own, `.BTF`, stripped or
not. gd reads them after the analysis, into `/BTF`, unless the file has
debug information, which says more. A module's types build on those of its
kernel: without `--btf` a note says so, and with another kernel's it is an
error. One built outside its kernel's tree goes with any that has the types
it uses; a note counts those it hasn't. A module without the section gets
the prototypes of what it calls, by `--btf` with a kernel of the release it
says it is for. A module that comes compressed (`.ko.zst`, `.ko.xz`) is to
be unpacked first.

```console
$ gd open dm-mod.ko --btf /sys/kernel/btf/vmlinux
[gd] dm-mod = dm-mod.ko in .gd.toml
imported dm-mod: x86:LE:64:default, 354 functions; recovery: 431 pointers, 1 never return, 24 relocations applied, 62 flows by Linux's tables, 5266 types by BTF, 583 prototypes by BTF
```

**A fat Mach-O** (a universal binary) holds a slice per architecture.
gd opens the first unasked, and a note names the others. `--arch ARCH`
opens one as a program of its own: its alias is the file's with the
architecture. A thin Mach-O of that architecture opens as it is; another
architecture's is an error. `patch export` writes the slice alone. (This
example and the next leave out the line `imported …`.)

```console
$ gd open tool
[gd] tool is a fat Mach-O of x86_64, arm64e: opening x86_64, the first; `gd open tool --arch arm64e` opens arm64e (alias tool_arm64e)
$ gd open tool --arch arm64e
[gd] tool_arm64e = tool (arm64e) in .gd.toml
```

**A kernelcache** (an `MH_FILESET` Mach-O: macOS 11 and iOS 15 on, Apple
silicon) holds the kernel and its kexts. `--kext BUNDLE` opens one image
as a program of its own, the kernel too (`--kext com.apple.kernel`),
under the last part of its bundle id. gd takes it out of the file: its
segments at the cache's addresses, its pointers as the cache's chained
fixups set them, its own symbols. What it uses of other images has an
address alone: [`gd sym copy`](#copying-names) names it. A name that
matches no image gets those close to it. The file is decompressed first
(`img4tool -e` unpacks an `.im4p`); without `--kext`, Ghidra loads all of
it as one program. `patch export` writes the kext alone.

```console
$ gd open kernelcache --kext AGXG15C
[gd] AGXG15C = kernelcache (com.apple.AGXG15C) in .gd.toml
$ gd open kernelcache --kext AGXG15
error: no kext AGXG15 among the 362 images
  tip: did you mean com.apple.AGXG15C?
```

**A dyld shared cache** (macOS 11 and iOS 14 on) holds the system's
libraries, 4,141 images in macOS 27.3's.
`--image IMAGE` opens one as a program of its own, as `--kext` does a
kext. gd reads the parts it needs of the cache's files, 7 GB of them, and
writes the image alone:

- its segments at the cache's addresses, with its pointers as the cache's
  slide information (versions 2, 3 and 5) sets them;
- its own symbols, imports, exports and functions' starts. An iOS cache
  keeps the names of local functions in a file of its own, `.symbols`:
  they are the program's when it is there, and a note says when it isn't.

FILE is the cache without a suffix (`dyld_shared_cache_arm64e`), its
subcaches (`.01`, `.25.dylddata`) beside it. One the image needs and that
isn't there, or is of another build, is an error that names it. A cache
is no program by itself: without `--image`, an error says so.

In a cache a library calls another through stubs its builder put between
the images, so the C reads `func_0x…` until [`gd sym copy
CACHE`](#copying-names) names them. Left out of `libobjc.A` is what the
builder put there for all images: their selectors and class tables, 128 MB
(`__OBJC_RO`, `__OBJC_RW`).

```console
$ gd open dyld_shared_cache_arm64e --image MultitouchSupport
[gd] MultitouchSupport = dyld_shared_cache_arm64e (/System/Library/PrivateFrameworks/MultitouchSupport.framework/Versions/A/MultitouchSupport) in .gd.toml
imported MultitouchSupport: AARCH64:LE:64:AppleSilicon, 631 functions; recovery: 7 functions added, 12 joined, 1 jump tables, 30 tail calls out of it
$ gd open dyld_shared_cache_arm64e --image SwiftUICor
error: no image SwiftUICor among the 4141 images
  tip: did you mean /System/Library/Frameworks/SwiftUICore.framework/Versions/A/SwiftUICore?
```

### gd info

The program summary. `--stats` also counts defined data, comments and
references (slower).

| Field | Meaning |
|---|---|
| `file`, `sha256` | the workspace's file for it, and the hash of what was imported |
| `file_missing` | that file isn't there any more |
| `analyzed` | `false` of a program imported with `--no-analyze`: `gd open DB --analyze` analyses it |
| `entry_points` | where execution may start: the file's entry, and what it exports |
| `data_items`, `comments`, `xrefs` | with `--stats`: how many there are |
| `relocations_left` | relocations of an object file Ghidra can't apply, by type: the code there has wrong addresses, and `dis` marks each |
| `recovered` | what the recovery passes found, by count (`strings_added`: those Ghidra's search leaves out; `outlined`: [parts a compiler made of several functions](PASSES.md#code-a-compiler-outlined), in place in their C), and in a Go program the functions gd named by Go's table of them where Ghidra has no reader for it (`go_functions`), the parameters (`go_prototypes`) and field tags (`go_tags`) it set, in a Rust one its literals (`rust_literals`) |

```console
$ gd info --fields program,imagebase,memory_bytes,functions,language,global_symbols,imports,strings,blocks
program         kext
imagebase       fffffe0007108c20
memory_bytes    1486143
functions       2713
language        AARCH64:LE:64:AppleSilicon
global_symbols  5200
imports         929
strings         6715
blocks          19
```

### gd ls

The workspace's programs, then the project's others.

| Field | Meaning |
|---|---|
| `name` | its alias (or its name in the project) |
| `file` | the binary, relative to the workspace |
| `arch`, `kext`, `image` | a fat Mach-O's slice, a kernelcache's kext, a dyld shared cache's image |
| `default` | the workspace's default |
| `open` | the bridge has it open |
| `missing` | an alias whose program is not in the project (`gd open ALIAS` imports it) |
| `project`, `size`, `used` | with `--all`, every program of every project in `projects_dir`: its database's bytes, and when a command last used it |

### gd use

`gd use DB` makes DB the workspace's default; `gd use` prints it.

### gd save, gd close, gd status

| Command | Does |
|---|---|
| `gd save` | save the program |
| `gd close [--no-save]` | save the project's programs (or drop what changed since the last save, which stops a busy or stuck bridge, too) and stop its bridge; when one can't be saved, say why and leave the bridge running; one that doesn't answer is terminated, which saves too, and it is an error when that didn't save everything; refused of a project open in [Ghidra's GUI](USAGE.md#ghidras-gui) |
| `gd status` | the running bridges: `project`, `pid`, `program`, `also` (other programs open), `up`, `ghidra`; `gui` when it is Ghidra's GUI; of a busy one, `busy` (the command it runs), `for` how long, `doing` (what it is at, and how far), `client` (the pid of the gd that waits for it, if one does) and how many are `queued`; one that gives no answer in 5 s has `doing` say so |

```console
$ gd status
project=kext  pid=676190  program=kext  up=12s  ghidra=12.2
```

### gd rm

`gd rm DB… [--force]` deletes programs from their projects and their
aliases from the workspace: all of them, or none when one can't go. One
that holds work, what [`gd export`](#gd-export) writes, stays unless
`--force`; the refusal shows its first lines. So does one another gd
writes to in the meantime. One that [Ghidra's GUI](USAGE.md#ghidras-gui)
shows stays in any case.

### gd proj

| Command | Does |
|---|---|
| `gd proj ls` | the projects in `projects_dir`: `name`, `programs`, `running`, `path` |
| `gd proj rm PROJECT [--force]` | delete a project (a name in `projects_dir`, or a path), its bridge stopped first; one with a program that holds work, or with files that are no programs (an archive of types), stays unless `--force` |

### gd prune

Deletes the programs in `projects_dir` that nothing needs: it lists them,
and asks.

```text
gd prune (--gone | --unused DAYS | both) [--force] [-n | -y]
```

| Option | Meaning |
|---|---|
| `--gone` | those whose file was deleted: nothing can import them again. One on a disk that isn't mounted, or that you may not look for, is not taken for deleted |
| `--unused DAYS` | those no command used for DAYS days (`60` or `60d`) |
| `--force` | those that hold work, too |
| `-n`, `--dry-run` | list them, and delete nothing |
| `-y`, `--yes` | don't ask |

- **What it lists is what goes**: `-f`, `--sort` and `--limit` pick the
  programs, and those they leave out stay.
- **The question** needs a terminal. Without one, `prune` deletes
  nothing and exits 0, unless `--yes` is given.
- **What stays**: a program that holds work, as for [`gd rm`](#gd-rm) (its
  project's bridge starts to look), and those of a project open in a
  bridge or in Ghidra.
- A project left without programs goes too, unless it holds other files
  (an archive of types, say). An unused program keeps its
  alias, and `gd open ALIAS` imports it again.
- A program gd doesn't know the file of (another Ghidra imported it) isn't
  taken for one whose file is gone.

| Field | Meaning |
|---|---|
| `name`, `project` | the program |
| `size` | its database's bytes |
| `used` | when a command last used it, or it was last saved |
| `why` | `its file is gone`, `unused 75 days` |
| `file` | what it was made from |

```console
$ gd prune -n --gone --unused 60
[gd] would delete 2 programs, 61 MB (one that holds what you set would stay); nothing was deleted
hello2  (1098206)  project=work  used=3 days ago  why=its file is gone  file=~/work/hello2
kext  (63700992)  project=kc  used=75 days ago  why=unused 75 days  file=~/kc/kext.macho
```

`gd rm`, `gd proj rm` and `gd prune` log each program they delete in
`~/.local/state/gd/deleted.jsonl`: `time`, `command`, `project`,
`program`, `size`, `used`, `why`, and the `file` it was made from.

## Code

### gd dis

Disassemble from an address, or all of a function.

| Option | Meaning |
|---|---|
| `-n N` | instructions (default 20; a function: all of it) |
| `--end ADDR` | up to this address, inclusive; `gd dis 0x1000..0x1040` too |
| `-C N`, `--context N` | N instructions before ADDR and N after, `>` marking it; a function: N before it and N after |

Its text is assembly, on a pipe too: labels on their own lines, each
instruction's address, bytes, mnemonic and operands, its end-of-line
comment after `;`, and a relocation nothing applied (`not applied: TYPE
SYMBOL`). In Linux and its modules each trap of a `WARN` or a `BUG` has a
comment, where the kernel was built with them: the source's file and line
and, since 6.19, what it warns of (`WARN fs/overlayfs/export.c:139:
dir->d_sb->s_dev != stat.dev`).

```console
$ gd dis AGXArmFirmware::bootFirmware+0x2c -C 2
  fffffe0008e852c4  1f682838  strb    wzr, [x0, x8]
  fffffe0008e852c8  9f9e0738  strb    wzr, [x20, #0x79]!
> fffffe0008e852cc  00fc4af9  ldr     x0, [x0, #0x15f8]
  fffffe0008e852d0  610e4bf9  ldr     x1, [x19, #0x1618]
  fffffe0008e852d4  100040f9  ldr     x16, [x0]
```

`-o jsonl` gives rows: `label`, `address`, `bytes`, `mnemonic`,
`operands`, `refs`, `comment`, `relocation` (not applied), `at` (the asked
instruction).

### gd dec

Decompile functions with Ghidra's decompiler. The C is plain, whole and
unnumbered unless a window asks for lines. Locals are declared one line
per type (`long lVar1, *plVar3;`); line numbers, here and in other
commands' rows, are those of the C as `--raw` prints it.

| Option | Meaning |
|---|---|
| `--lines A:B` | lines A to B, numbered (`A:`: to the end) |
| `--grep RE` | the lines matching RE, numbered, any case |
| `--at ADDR` | the statement holding ADDR, marked `>`, with 3 lines around it (FUNC: the function holding ADDR) |
| `--case N` | a switch's case N (`0x40`, `64`, a character, an enum's member, `default`), marked `>`, under its `switch` line, then the lines its gotos go to; `default` for a value the switch's table sends there; without such a case, the lines that compare with N |
| `-C N`, `--context N` | lines around `--grep` matches or `--at` |
| `--addr` | each line's address in front of it |
| `--no-locals` | without the local variables' declarations (`gd lvar ls F` lists them) |
| `--raw` | every line as Ghidra prints it: each local declared on its own |
| `--out FILE` | the C to FILE, its folder made; `--out DIR/`, one file per function, each written as it is made |

FUNC may be several functions, and `-` reads them from stdin, the first
word of each line (what a list prints first):

```sh
gd fn ls -f 'name ~ init' -o ids | gd dec - --out init/
```

Code the decompiler finds unreachable isn't in the C. Its warning says
where such a block starts, and gd which calls went with it: `WARNING:
Removing unreachable block (ram,0x0010000c): lost @ 0010000c`. Nor is what
only a static key leads to in Linux, or a fault: a note says where that is,
and what it calls.

Ghidra's decompiler never ends with some functions that have the types of
debug information. After five seconds gd starts a second one beside it that
[lacks the rule at fault](GHIDRA.md#the-decompiler-and-types), and a note
says when the C, or a row of any command that reads it, is from that one.

```console
$ gd dec AGXArmFirmware::bootFirmware --grep timeout -C 1
// AGXArmFirmware::bootFirmware @ fffffe0008e852a0
   56                              (
   57                              "AGXk: %s:%d:%s: !!! Timeout while waiting for the GPU firmware to come up (%us) at timestamp %llu\n"
   58                              );
```

`--case` compares values, so `--case 0x43` finds the `case OP_CLOSE:` of
an enum:

```console
$ gd dec dispatch --case 0x43
// dispatch @ 00100000
    7    switch(o) {
--
   16    case OP_OPEN:
>  17    case OP_CLOSE:
   18      say("open or close");
   19      break;
```

Constants print in hex (`this + 0x2710`), 0 to 9 as digits.

### gd fn

| Command | Does |
|---|---|
| `gd fn ls [PATTERN] [--start ADDR] [--end ADDR]` | list functions |
| `gd fn get FUNC` | one function: `signature`, `calling`, `params`, `refs_to`, `refs_from`, its comment, `end`, `inside`; an import: `import`, and `stub`, its PLT entry |
| `gd fn gaps` | code no function holds: what analysis may have missed |
| `gd fn mem FUNC… [--depth N] [--via ACCESSOR]…` | a function's [loads and stores](#memory-accesses); `--depth`: what the functions it calls read and write too, N calls deep; `--via`: each call of ACCESSOR as a row, with its arguments; `-` reads the functions from stdin |
| `gd fn create ADDR… [--end ADDR]` | make a function at each ADDR (Ghidra finds the end, or END is its last byte); `-` reads them from stdin |
| `gd fn rm FUNC` | delete a function, by its name or its start (its code stays, and is the function's that runs on into it) |
| `gd fn noret FUNC [--off]` | say that a function (its name or its start) or an import never returns; `--off`: that it does |

`fn ls` rows: `name`, `address`, `size`, `mangled`, `import` (a PLT stub),
`thunk` (the function it jumps to), `noret` (it never returns), `tags`.
`signature` is there when `--fields` names it (and Ghidra knows more than
its default). Ghidra's stand-ins for imports in its EXTERNAL block are
left out.

```console
$ gd fn ls firmware --fields address,name,size --limit 4
fffffe0008e302f4  AGXAccelerator::setupFirmwareMapper  (8)
fffffe0008e30338  AGXAccelerator::postBootFirmware  (8)
fffffe0008e305cc  AGXAccelerator::populateInitSequenceFirmware  (8)
fffffe0008e3f388  AGXAccelerator::initFirmwareKext  (624)
```

`fn get`'s `end` is the last address of the part its entry is in; `inside`
lists other entry points in its body, which a call or an export reaches:
functions Ghidra took for its code.

`fn gaps` rows: `address`, `end`, `size`, `insns`, `first` (its first
instruction), `padding` (only NOPs and traps), `undefined` (bytes Ghidra
never disassembled that read as a function), `handler`, `refs_to`, `loc`.
A row ends where the code before it doesn't go on, so each is one
function's as a rule. Exception handlers are code of the function around
them that only the unwinder goes to: a note says how many are left out,
and `--handlers` lists them too, with `handler`. This makes functions of
all rows, in one undo point:

```console
$ gd fn gaps -f 'NOT padding' -o ids | gd fn create -
created 2 functions
```

In ARM code an odd ADDR is a Thumb function, as in a pointer; an even one
is read as the code around it is. `fn create` checks every ADDR first; one
Ghidra then refuses is a note (an `error` row in JSON), and the others are
made.

The analysis finds most functions that never return, but in a Windows
program nothing shows whether an import returns. `fn noret` ends the code
of the callers at the call (`--off`: it goes on), and what then never
returns either, or does, follows, but for functions you said it of
yourself. Functions you made, named or changed in the code behind the call
stay, and so do your comments, tags and types there. (What Ghidra's window
sets of a call's flow doesn't.)

```console
$ gd fn noret note
note never returns; with it: notes, FUN_180001200
```

`--off` says in a note which calls end their function still, as another one
starts behind.

A prototype with `__noreturn` ([`type apply`](#gd-type)) says the same, and
a later one without takes that back: the callers go on. What the analysis
found, or `fn noret` said, stays then, as a note says: `__noreturn` is
easily forgotten.

#### Memory accesses

`fn mem` rows, one per load or store the decompiler emits, plus direct
reads and writes of globals, what `memcpy`, `memset` and their like touch,
and the reads the C leaves out. A device's register has each read and
write the code does, in order:

| Field | Meaning |
|---|---|
| `address`, `line` | the instruction, and the line of the C as `gd dec F --raw` prints it |
| `kind`, `size` | `load` or `store`, bytes; `call` with `--via` |
| `base`, `offset` | the root pointer and the byte offset |
| `index`, `scale` | a variable array index; `$k` is a loop's, for a pointer it steps: `param_1+0x51c+$k*0x30` |
| `var` | the pointer variable the C dereferences, when it isn't the base |
| `field` | `Struct.field` when the base is a typed structure pointer |
| `element` | which element from the pointer that field is in, where not its own: `-1` in `p[-1].next`. In an array, or in a structure around the one pointed to (the kernel's `container_of`): the place is right, but `field` isn't its name |
| `expr` | all of it as one string (`this+0x230`) |
| `is` | where a variable in `expr` leads, when paths set it differently: `param_1+0xe24 or param_2+0xf34` |
| `value` | what a store writes |
| `call` | the function that copies or fills `size` bytes there |
| `unused` | nothing uses what this read, so the C doesn't show it: a register read for its effect. `base` is the register the code has it in |
| `use`, `to` | the statement a load is part of; the global its value is copied to |
| `cond` | the conditions it is under, outermost first: `if (n < 6); while (true)` |
| `function`, `depth` | with `--depth`: whose row it is, and how many calls down |

A base is `this`, `param_2`, a global (`name+0xoff`), what a function
returned (`ret:F`), or a pointer loaded from one of these:
`*(this+0x10)` is the pointer at offset 0x10 of `this`. Bases are followed
through casts, variables and pointer arithmetic, so two pointers into the
same buffer show the same base. Two reads of a variable are one in the C
when nothing is written in between: each instruction has its row, on that
line. A loop that goes down reads
`g_recs+0xf0-$k*0x20`.

`--depth N` puts the rows of each function called where it is called, in
the order the C runs, with the caller's arguments in place of the
parameters: `reg_write(this->regs, 0x10, 5)` gives a store to
`*(this+0x10)+0x110`. An argument that is a variable stays the callee's
parameter. Imports and functions that don't return aren't followed, nor
are calls through a pointer, but for a virtual one with one method here: a
note counts those it couldn't follow, and names the methods it took.

```console
$ gd fn mem Dev::start --depth 1 -f 'kind = store' --fields function,expr,value,cond
function=reg_write  expr=*(this+0x10)+0x110  value=5 or 0x12
function=ring_push  expr=this+0x20+uVar1*4  value=0xabc  cond=if (*(int *)(this + 0xc) == 3); if ((ulong)uVar1 < 6)
function=ring_push  expr=this+0x18  value=uVar1 + 1  cond=if (*(int *)(this + 0xc) == 3)
function=Dev::start  expr=this+0x8  value=1
```

### gd xref

| Command | Does |
|---|---|
| `gd xref to ADDR [--all]` | references to ADDR: calls, jumps, data; of a function, by its name or address, also what goes by a stub (its PLT entry); `--all`: those from file metadata too |
| `gd xref to ADDR --in OTHER` | the references program OTHER makes to it: a kext's calls of the kernel's function |
| `gd xref to STRUCT.member` | the reads and writes of a structure's member, in every function |
| `gd xref to '*(g + 0x10)' [--all]` | the reads and writes of memory a global leads to, written as `dec` prints it; `--all`: also those that reach it only past an array's first element, which a note counts |
| `gd xref from ADDR` | references from an instruction, or from all of a function |

| Field | Meaning |
|---|---|
| `from`, `to` | the two ends (`xref to` rows have `from`, `xref from` rows both) |
| `loc` | the other end as `name+0xoff` |
| `kind` | Ghidra's reference type: `unconditional_call`, `computed_call`, `data`, `read`, `write`, … |
| `vtable`, `slot` | a data reference from a C++ vtable's slot |
| `via` | the GOT's slot (or ARM's constant in the code) this reads the address from, where Ghidra doesn't follow what is done with it |
| `slot`, `disc`, `method`, `maybe` | a virtual call ([`find calls`](#gd-find)) |
| `send`, `method`, `maybe` | an Objective-C message ([`find calls`](#gd-find)) |
| `line`, `text` | a member's access: its line of the function's C; `element`: in which element from the pointer, as in [`fn mem`](#memory-accesses) |
| `line`, `expr`, `size`, `value`, `use`, `cond`, `call`, `unused` | memory's access, as in [`fn mem`](#memory-accesses); `k`: which element |

A row leaves out the function its `loc` names; `-f 'function = F'` filters
on it, and `--fields from,function` shows it. A stub given by its address
has its own references alone. References from file metadata (unwind tables,
the dynamic section, ELF headers) are left out; `--all` has them. `xref
from FUNC` leaves out the function's own stack variables and its jumps
inside itself.

Virtual calls load their slot and make no reference; `xref to` a virtual
method, or a vtable's slot, finds them by the slot, as `find calls` does.
`maybe` marks one that may call another class's method: `-f 'NOT maybe'`.
`xref to` an Objective-C method has the messages that may reach it, and
`xref to save:` every message with that selector, in the same way.

**A member's accesses** come from the C, so they are those of the
functions whose variables, parameters or globals have the structure's
type, or that call a function taking one. gd decompiles these, several at
a time. `kind` is `read`, `write`, or `data` where the code takes the
member's address (`&c->state`); a copy of the whole structure is none of
these. A note counts the rows with an `element`, which may be no such
member: `-f 'NOT element'` leaves them out. The
[Guide](GUIDE.md#find-what-reads-and-writes-memory) names a member.

```console
$ gd xref to Conn.state
from=00101149  loc=get_state  kind=read  line=5  text=return c->state;
from=0010114d  loc=set_state  kind=write  line=5  text=c->state = s;
from=00101172  loc=pass+0x4  kind=data  line=5  text=take(&c->state);
from=00101178  loc=global  kind=write  line=7  text=g_conn.state = 4;
```

A place in a table or a structure has the functions that reach it by an
index or from another part too, which no reference shows: by their C, with
`expr`. When more than 40 functions use the object, a note has the command
for those.

**Memory a global leads to** is written as `dec` prints it, with or
without its casts, offsets in bytes:

| Target | The reads and writes of |
|---|---|
| `'*(g_dev + 8)'` | offset 8 of what the pointer `g_dev` points to |
| `'*(*(g_dev + 0x10) + 4)'` | offset 4 of what the pointer there points to |
| `'*(&g_buf + 0x40)'` | offset 0x40 of `g_buf` itself, also by code that names another part of it or its end |
| `'g_recs[3]'`, `'g_recs[$k]'` | an element of an array, or any element |
| `'*(g_recs + 0x10*$k + 8)'` | that offset in any element |
| `'*($p + 0x280)'` | that offset from any pointer |

`*($p + …)` reads the C of every function, the others that of the functions
using the global. gd works out an index's range from the code that computes
it: `tab[i & 0x1f]` is any of 32 elements, `tab[(signed char)c]` may be
before `tab`. One whose end that doesn't tell is taken to go up from its
offset, or down as a loop from the end does; what only that reaches is
counted, and listed with `--all`, as is any index from a pointer.

```console
$ gd xref to '*(g_dev + 8)'
from=001000b7  loc=dev_reset+0x7  kind=write  size=4  line=7  expr=*(g_dev)+0x8  value=7
from=001000d7  loc=dev_state+0x7  kind=read  size=4  line=4  expr=*(g_dev)+0x8  use=return *(undefined4 *)(g_dev + 8)
```

### gd cg

| Command | Does |
|---|---|
| `gd cg callers FUNC [--depth N]` | the functions calling FUNC (`name`, `address`, `call_site`, `depth`) |
| `gd cg callees FUNC [--depth N]` | the functions FUNC calls |
| `gd cg dot [--limit N]` | the whole call graph as Graphviz DOT; `-o json`: `nodes` and `edges` |

Each function is listed once, at its first depth; `parent` is the
function it was reached from. `-o tree` nests each function under the one
it calls (or is called by).

Virtual calls count: `virtual`, with `slot` and `disc`. Of a virtual
method's callers, those marked `maybe` may call another class's method,
and `--depth` stops there. `callers` takes a method no function has (pure
virtual) and a vtable's slot too. `callees` has the functions a virtual call's
discriminator or vtable names, and a note counts the calls nothing names.

Objective-C messages count too: `send` says how each is sent, as in
[`find calls`](#gd-find). `callees` has the method when the receiver's
class says it, or when only one in the program has the selector; `maybe`
marks one that isn't certain. Else the row is the selector's, and
`targets` says how many methods have it. A method of another image is a
row with `outside`: `+[NSString stringWithFormat:]`. `callers` takes a
selector as well (`gd cg callers save:`), and `--depth` goes on through a
message its receiver settles, or whose selector has one method.

Code that no function holds has a row too: `outside`, in another image (a
kext's call of the kernel; [`sym copy`](#copying-names) names it), or
`no_function`, in this one (`gd fn create` makes one).

### gd addr

Describe addresses: each one a row, or a block of lines on a terminal.

| Field | Meaning |
|---|---|
| `loc` | `name+0xoff`: the function holding it, else the string or data item, else the nearest meaningful symbol, else `block+0xoff` |
| `block`, `block_offset`, `perms`, `file_offset` | the memory block, and the offset in the file |
| `function_offset` | its offset in its function |
| `code` | the instruction covering it |
| `data`, `data_address`, `value`, `target` | the data item there, its value; a pointer's `target` |
| `vtable`, `slot` | a C++ vtable's slot |
| `symbol`, `labels` | the name exactly there, and the labels when there are several |
| `points_to` | an address that the bytes there hold, where no data item is, with its `target` |
| `code_address`, `value_address`, `data_path` | where the instruction or the value covering it starts, when not there; the value's place in its structure or array |
| `kind`, `source`, `mangled`, `export` | that name's: what [`sym ls`](#gd-sym) says of it, and who gave it (`IMPORTED`: the file; `ANALYSIS`; `USER_DEFINED`) |
| `refs_to` | how many references it has (none from file metadata) |

Of several, a bad one is a row with `error`, and a `hint` where something is
close; the others still print. An address outside memory is one too, unless
the program refers to it, as to a device's register.

```console
$ gd addr fffffe0007c4e0b0 -o table
fffffe0007c4e0b0  AGXAcceleratorG15X::vtable+0x10
  block    __const+0xb6d0  r--  file 0xd4a20
  data     pointer @ fffffe0007c4e0b0 = fffffe0008ea3a14 -> AGXAcceleratorG15X::~AGXAcceleratorG15X
  symbol   PTR_~AGXAcceleratorG15X_fffffe0007c4e0b0
  refs_to  1
```

### gd class

| Command | Does |
|---|---|
| `gd class ls [PATTERN]` | C++ and Objective-C classes |
| `gd class get CLASS` | one class, with the classes `derived` from it |
| `gd class fields CLASS` | the offsets its methods read and write: what the object holds |
| `gd class slots CLASS` | what a call through it reaches: its vtable, slot by slot; an Objective-C class's selectors |
| `gd class external [PATTERN]` | the external methods of IOKit's user clients: selector, handler, checks (PATTERN: a part of the client's name) |

Classes come from RTTI, which a stripped binary keeps: the Itanium ABI's
typeinfo (GCC, Clang) or Microsoft's; from vtable symbols where there is
none (a kext), and in an IOKit image from each class's OSMetaClass
registration, which gives its base and object size. [Work with C++
classes](GUIDE.md#work-with-c-classes) explains them. Objective-C's come
from the metadata its runtime reads
([Guide](GUIDE.md#read-an-objective-c-program)).

| Field | Meaning |
|---|---|
| `class` | its name |
| `bases` | its base classes |
| `size` | the object's size (IOKit registrations) |
| `typeinfo` | its RTTI object (Microsoft's: its type descriptor) |
| `vtable`, `slots` | the vtable's address point and its number of slots |
| `secondary` | a class with several bases: its other vtables (`offset` = minus the base's offset) |
| `metaclass` | an IOKit class's metaclass vtable |
| `kind` | `objc`: an Objective-C class |
| `object`, `methods`, `ivars`, `protocols`, `categories` | an Objective-C class's: the class object's address, how many methods and instance variables it has, the names of its protocols and of the categories that add to it |
| `outside` | an Objective-C class of another image that a category here adds to: its base and size aren't known |

```console
$ gd class get AGXArmFirmware
class      AGXArmFirmware
bases      AGXFirmware
size       7768
vtable     fffffe0007c46738
slots      314
metaclass  fffffe0007c47190
derived    AGXArmFirmwareChinookCommon

$ gd class slots AGXArmFirmware --limit 3
fffffe0007c46738  fffffe0008e8c83c  slot=0x0  target=AGXArmFirmware::~AGXArmFirmware
fffffe0007c46740  fffffe0008e8b8f8  slot=0x8  target=AGXArmFirmware::~AGXArmFirmware
fffffe0007c46748  fffffe0008c03b94  slot=0x10
```

`class fields` rows, from the C of every method: `offset`, `size` (the
largest access; `sizes` when they differ), `reads`, `writes`, `passed`
(its address given to a function: an object inside this one), `member`
(when the structure names it), `methods` (how many touch it) and `in` (the
first three). An Objective-C class has a row for each instance variable it
declares, with its `type`, whether a method touches it or not. Of several
classes with one name each has rows of its own, with the `vtable` that
holds the methods; those of methods in none have no `vtable`, and a note
names them.

```console
$ gd class fields Dev
offset=0x0  size=8  reads=1  methods=1  in=stop
offset=0x8  size=4  writes=2  methods=2  in=start, stop
offset=0xc  size=4  reads=1  methods=1  in=start
offset=0x10  size=8  reads=2  methods=2  in=start, stop
offset=0x18  passed=1  methods=1  in=start
```

`class slots` rows: `address` (the slot's own), `slot` (its offset in the
vtable), `value` (what it holds), `target` (its function's name). A class with
several bases has a table for each: the rows of those after its first
have the table's `base` and `offset`; no `base` where nothing says which
of two it is, or that it isn't a virtual one's. For a class without a vtable (an
abstract one), the rows are its part of the nearest `class` deriving
from it; it is an error where nothing says which part that is. Of several
classes with the name (`(anonymous namespace)::Impl` of two files), the rows
are of each, one after the other, and a note says so. An Objective-C class's
`slot` is a selector, `address` its method's, and `type` the method's
declaration; its categories' methods are among them, its superclass's aren't.

```console
$ gd class slots Store -f 'slot ~ s'
00000068  slot=save:  target=-[Store save:]  type=- (void)save:(int)
00000070  slot=reset  target=-[Store reset]  type=- (void)reset
000000b4  slot=save:as:  target=-[Store save:as:]  type=- (void)save:(int) as:(id)
0000005c  slot=shared  target=+[Store shared]  type=+ (id)shared
00000134  slot=sync  target=-[Store(Sync) sync]  type=- (void)sync
```

`class external` rows, one per selector of each table a client hands
IOKit ([Find external methods](GUIDE.md#find-external-methods-system-calls-and-mig-routines)):

| Field | Meaning |
|---|---|
| `address`, `target` | the handler (none: the client goes on by itself) |
| `class`, `selector` | the user client, and the number a process calls it by |
| `scalars_in`, `size_in` | how many 64-bit values, and how many bytes of a structure, the call must pass; `any` for as many as it likes, left out for none |
| `scalars_out`, `size_out` | the same for what it gets back |
| `async` | may be called asynchronously |
| `entitlement` | what the calling process must have |
| `table` | the table, or the entry when it stands alone |
| `by` | the function that hands it over, when that isn't the client's `externalMethod` |

```console
$ gd class external AppleJPEG -f 'selector > 5'
fffffe00098faa58  class=AppleJPEGDriverUserClient  selector=6  target=AppleJPEGDriverUserClient::startEncoder2024  size_in=3488  size_out=3488  async=true  table=fffffe0008221b38
fffffe00098faa8c  class=AppleJPEGDriverUserClient  selector=7  target=AppleJPEGDriverUserClient::startDecoder2024  size_in=3488  size_out=3488  async=true  table=fffffe0008221b38
fffffe00098faac0  class=AppleJPEGDriverUserClient  selector=8  target=AppleJPEGDriverUserClient::turnOnJPEGHWForTunables  size_in=4  table=fffffe0008221b38
fffffe00098faaf0  class=AppleJPEGDriverUserClient  selector=9  target=AppleJPEGDriverUserClient::clearCoreAnalysisCounter  table=fffffe0008221b38
```

## Data

### gd mem

| Command | Does |
|---|---|
| `gd mem map` | memory blocks: `name`, `start`, `end`, `size`, `perms`, `file_offset` (of its first byte in the input file; none where the loader made it), `volatile` (a device's registers: `io_40022000`, which gd adds where code reads or writes outside the file, as it does a raw image's RAM, `ram_20000000`) |
| `gd mem read ADDR [SIZE]` | a hexdump of SIZE bytes (default 64) |
| `gd mem read ADDR [SIZE] --as TYPE [-n N] [--in OTHER]` | N values of TYPE (1, or what SIZE holds) |
| `gd mem read ADDR … --file-bytes` | the input file's bytes there, not the program's: before relocations, patches and what the loader filled in |
| `gd mem read OFFSET … --file-offset` | ADDR is an offset in the input file (`0x40`, `64`) |
| `gd mem data [--start ADDR] [--end ADDR] [--expand]` | defined data and its values |

`--as` takes `u8` to `u64`, `i8` to `i64`, `f32`, `f64` and `ptr`; any
[C type](SYNTAX.md#types) or type of the program; `T[N]` for N of them; or
a layout given inline, read for this once and stored nowhere. Values are
in the program's byte order.

One value of a structure is a row per field: `address`, `offset`, `field`
(its path: `hdr.size`, `ring[2].head`), `type` and `value`. Several are a
row each: `index`, `address`, then every field by its path (one called
`index` or `address` itself as `_index`, `_address`).

| Value | In a field's row | In a record's |
|---|---|---|
| unsigned | `value` in hex, `dec` | the hex |
| signed, float | `value`, a number | the number |
| an enum | `value`, `text`: its member, or members (`A \| B`) | the member |
| a pointer | `value`, `target` where it lands in the program | the target, else the address; nothing when null |
| `char *` | also `text`, the string it points at | the string |
| `char[N]` | `value`, the text up to its NUL (`bytes` when it isn't text) | the same |
| `u8[N]` | `bytes` | the same |

```console
$ gd mem read ops --as 'struct { char *name; u32 flags; void *fn; }' -n 2
00104060  read  index=0  flags=0x3  fn=do_read
00104078  write  index=1  flags=0x5  fn=do_write
```

`ptr` rows also carry `vtable` and `slot` inside a vtable, and a pointer
into Ghidra's EXTERNAL block is named by its relocation. `--in OTHER`
names the pointers that leave this program in OTHER (a kext's pointers
into the kernel): `target` = `kernel!name+0xoff`.

```console
$ gd mem read AGXArmFirmware::vtable+0x10 --as ptr -n 3
fffffe0007c46738  fffffe0008e8c83c  offset=0x0  target=AGXArmFirmware::~AGXArmFirmware  vtable=AGXArmFirmware::vtable  slot=0x0
fffffe0007c46740  fffffe0008e8b8f8  offset=0x8  target=AGXArmFirmware::~AGXArmFirmware  vtable=AGXArmFirmware::vtable  slot=0x8
fffffe0007c46748  fffffe0008c03b94  offset=0x10  vtable=AGXArmFirmware::vtable  slot=0x10
```

`mem data` rows: `address`, `name`, `size`, `type`, and its `value` (a
string's text, a pointer's address and `target`, a scalar as the listing
shows it) or `bytes` (an array's or structure's first bytes). `--expand`
lists each array element and structure field instead (`path`), and with
`--start`/`--end` only those inside the range.

### gd sym

| Command | Does |
|---|---|
| `gd sym ls [PATTERN] [--all]` | symbols (`--all`: also the names Ghidra makes up, `DAT_…`, `LAB_…`): `name`, `address`, `kind` (`function`, `label`, `class`, `namespace`, …), `mangled`, `import`, `export` |
| `gd sym rename ADDR NAME` | name ADDR: a function, a global or a label, or what this program uses there in another image |
| `gd sym rm ADDR` | remove the name at ADDR (Ghidra's comes back: `FUN_…`) |
| `gd sym copy OTHER` | name what this program uses in other images as OTHER does |

`sym ls` lists every label, also one beside another at its address, but
not the mangled name a loader keeps beside the demangled one (that is
the `mangled` field). An import, a function or data of another file, is
there once, its `address` where calls go through.

```console
$ gd sym ls bootFirmware --limit 2
fffffe0008e30338  AGXAccelerator::postBootFirmware  kind=function  mangled=__ZN14AGXAccelerator16postBootFirmwareEv
fffffe0008e852a0  AGXArmFirmware::bootFirmware  kind=function  mangled=__ZN14AGXArmFirmware12bootFirmwareEv
```

#### Copying names

`gd sym copy OTHER` is for a kext out of a kernelcache or an image out of a
dyld shared cache, whose calls into the kernel, other kexts and other
libraries print as `func_0x…` or `thunk_EXT_FUN_…`. OTHER is the cache (its
file, or a kernelcache's alias), or a program that holds those images. It
names the addresses the program uses, so the C reads `_IOLog(…)`, and the
vtable slots a class inherits. Where Ghidra knows that a function never
returns (`_abort`, `_panic`), it is marked so from then on. The reply:

| Field | Meaning |
|---|---|
| `named` | addresses it named |
| `slots` | inherited slots it named in the classes' structures (`this->vtbl->release`) |
| `kept` | addresses you named: those names stay |
| `dispatch_tables`, `external_methods_named` | what the [recovery pass](PASSES.md) for external methods, run again, found: it knows their tables by the kernel's function that takes them |
| `addresses` | how many this program uses in other images: what it refers to, and each word of its data in their range. A dyld shared cache starts at `0x180000000`, so some are numbers (`0x300000010`) no image has a name for |

One `gd undo` takes it back. The names are the cache's, no work of
yours: `gd export` leaves them out. A cache the program isn't out of, by
its address and build id, is refused; a program isn't checked.

A dyld shared cache's builder makes the images' calls short cuts, and what
they pass through takes its name from where it leads:

| Name | What it is |
|---|---|
| `_CFRelease` | a stub or a branch island that goes to it |
| `_objc_msgSend$initWithPath:` | a stub that sends the selector |
| `PTR__kCFAllocatorDefault` | a slot of the pointers all images share, which holds its address |
| `sel_initWithPath:` | a selector, among all images' |

The stubs of an x86-64 cache keep no names: gd follows those of arm64.

With those names an image's Objective-C messages count as calls and the C
has them as messages ([Guide](GUIDE.md#read-an-objective-c-program)); its
classes get the names of superclasses in other images.

```console
$ gd -d AGXG15C sym copy kernelcache
named 903 of the 972 addresses this program uses in other images, and 3831 inherited slots of its classes; kernelcache has no name for 69
$ gd -d MultitouchSupport sym copy dyld_shared_cache_arm64e
named 407 of the 452 addresses this program uses in other images; dyld_shared_cache_arm64e has no name for 45
```

### gd str

`gd str ls [PATTERN] [--all] [--refs]`: defined strings (`address`,
`value`, `size`, `encoding`: `utf-16` or `utf-32`, none for 8 bits). Strings
in file metadata (section names, `.dynstr`, `.comment`, `.eh_frame`; a
Mach-O's `__LINKEDIT`, which has its symbols' names) only with `--all`.
`--refs` adds each one's references (up to 16).

A Rust program's literals have no NUL between them; each is a string of its
own. A format string's pieces are too, and the whole has a label of its
text: `sym ls fmt_`.

### gd type

| Command | Does |
|---|---|
| `gd type ls [PATTERN] [--all]` | the program's structures, unions, enums, typedefs and function types (`--all`: built-ins, arrays, pointers, the loader's and the unwind tables') |
| `gd type get TYPE…` | types as C, a member's comment after its offset (`-o json`: `name`, `kind`, `size`, members or values, and `c`) |
| `gd type create [C] [-F FILE]` | types from C declarations (stdin with `-`, or none; `-F`, `--file`: a file's), replacing those of the same name; `struct S;` makes an empty structure |
| `gd type rm TYPE…` | delete types; Ghidra's own (`uint`) stay, and one that another has as a member, unless that goes in the same command |
| `gd type field STRUCT OFFSET NAME TYPE` | set the member at OFFSET (`--rm`: remove it); a C structure's layout is fixed first, so members keep their offsets, and an empty structure of a class takes the size IOKit registers and its vtable |
| `gd type apply ADDR TYPE` | a function's prototype, at its name or its start (TYPE has `(`; a calling convention before the name, `int __stdcall f(int n)`, sets it; `...` for a variadic one; `__noreturn`, `_Noreturn` or C's and compilers' other words for it: also [`fn noret`](#gd-fn)), or the type of the data at ADDR |

```console
$ gd type create 'struct AGXRing { int head; int tail; void *slots; };'
created AGXRing
$ gd type field AGXRing 0x18 owner 'AGXArmFirmware *'
[gd] AGXRing's layout is fixed now: members keep their offsets
AGXRing+0x18: AGXArmFirmware * owner
$ gd type get AGXRing
struct AGXRing {
    int head; // 0x0
    int tail; // 0x4
    void *slots; // 0x8
    AGXArmFirmware *owner; // 0x18
}; // size 0x20
```

C with several types makes them all, and the reply names them. `packed` and
`aligned(N)`, as GCC, Clang and MSVC write them, are followed where they are
said of a structure or union with a name; of a member they are refused.

`type create` also takes the exact form `gd export` writes, one type at a
time: `struct __fixed(SIZE) NAME { __at(OFFSET) TYPE NAME; … }`.
Without `__at`, a member follows the one before it; `__at(OFFSET, LENGTH)`
gives one a length that isn't its type's. A name that isn't C's is between
backquotes, with a backslash before a backquote or a backslash in it:
``struct __fixed(0x10) `Pair<int, char>` { … }``. Such a
structure is filled where it is, so what holds or points at it keeps it,
and `struct __fixed(SIZE) NAME;` makes one only when there is none.

### gd find

| Command | Finds |
|---|---|
| `gd find str TEXT [--refs]` | text, any case: defined strings, then raw memory |
| `gd find bytes HEX` | a byte pattern, `??` for any byte, `4?` and `?4` for any half: `'e8 ?? ?? ?? ??'` |
| `gd find const VALUE [--size N\|--halves] [--no-refs]` | a constant: instruction operands, values and addresses built in code, switch cases, data |
| `gd find insn PATTERN [--regex] [--start A] [--end B]` | instructions whose text contains PATTERN, any case and spacing; `--regex`: any case, spaced as the rows have it (`mov w0,#0x21`) |
| `gd find sysreg REG [--read\|--write]` | the reads and writes of an ARM64 system register |
| `gd find calls FUNC [--args]` | the calls of a function: direct, through stubs, virtual, Objective-C messages; `--args` adds what each passes |
| `gd find c PATTERN [--regex]` | lines of the functions' decompiled C; with `--timeout SECS`, those found by then, the likely functions first |
| `gd find crypto` | crypto and checksum constants (SHA, MD5, AES, CRC, Blowfish, TEA, ChaCha, Base64), endian-aware, and functions named for crypto: `algorithm`, `kind` (`constant`, `name`), `function`, `used_by` |

`find str` rows are `address`, `value`, `size` and `encoding` (`utf-16`,
`utf-32`; none for 8 bits). One marked `undefined` is text no string is
defined at: the printable run around TEXT, read in the program's byte
order. One letter is looked for in 8 bits alone.

```console
$ gd find str 'usage:'
00104010  usage: %s FILE  size=16
001041a0  Usage: setup.exe  size=34  encoding=utf-16  undefined=true
```

`find const` rows say what VALUE is in `kind`:

| `kind` | VALUE is |
|---|---|
| `operand` | an instruction's immediate, shifted as it says (`#0x12, LSL #12` is 0x12000) |
| `displacement` | the offset of a load or store (`ldr x8,[x8,#0xa08]`) |
| `built` | completed by the instruction in a `register`, along straight-line code: `mov`+`movk`, `movw`+`movt`, `lui`+`ori` |
| `address` | an address the instruction completes: `adrp`+`add` in a `register`, or the load or store at it (from 0x10000 up) |
| `case` | a case of the switch whose jump is there, `to` its code (switches Ghidra's own analysis read) |
| `data` | bytes in data, in the program's byte order (`--size`, default 4, or 8 when it needs them), with the `refs` into them |

An `operand` or `displacement` too wide for one instruction is added in
two, and `text` has both: `add w9,w0,#0x12, LSL #12; cmn w9,#0x345`. That
one adds 0x12345, or compares with -0x12345: both find it. So it is with
PowerPC's `xoris r4,r3,0x5; cmplwi r4,0x4321`, a comparison with 0x54321.

`-f 'kind = data'` searches only there. In data VALUE is at a multiple of
its size (4 at most), or where data is defined; a note says when its bytes
are anywhere else. `--halves` looks for the two 32-bit halves of a 64-bit
value, which code may store apart: `half` is `low` or `high`, and one
below 0x10000 counts only near the other.

```console
$ gd find const 0xc08e21e84820490
fffffe0008e87f58  register=x8  loc=AGXArmFirmware::initFirmwareData+0x6b8  kind=built  text=movk x8,#0xc08, LSL #48
```

`find c` rows: `function`, `line` (as `dec --lines` numbers it),
`address`, `text`. The first search decompiles the program, several
functions at a time (a kext of 3,500 functions: 17 s); the C is kept with
the project, and a rename, a comment or a type redoes only the functions
it shows in. Interrupted, it goes on from there the next time.
`-f 'function ~ AGXFirmware'` limits what is decompiled. Where PATTERN is an
offset that isn't found, or not all C was read, a note says which commands
find it without the C.

```console
$ gd find c 'Timeout while'
fffffe0008bb8390  function=AGXArmFirmware::bootFirmware  line=53  text="AGXk: %s:%d:%s: !!! Timeout while waiting for the GPU firmware to come up (%us) at timestamp %llu\n"
```

`find sysreg` reads the encodings of `MRS` and `MSR`, so it finds a
register whatever the listing calls it. REG is an encoding
(`S3_5_C15_C6_2`), a name of Arm's or Ghidra's, or a PSTATE field (`PAN`,
`DAIFSet`), whose `MSR` with an immediate is a write too. Rows are
`address`, `loc`, `access` (`read`, `write`), `encoding` and `text`.

```console
$ gd find sysreg TPIDR_EL1
00100000  loc=FUN_00100000  access=read  encoding=S3_0_C13_C0_4  text=mrs x0,tpidr_el1
00100004  loc=FUN_00100000+0x4  access=write  encoding=S3_0_C13_C0_4  text=msr tpidr_el1,x1
```

`find calls` adds the virtual call sites of every vtable slot holding
FUNC, found by the shape of the call: an indirect call or jump through a
pointer loaded from `p + slot`, where `p` was loaded itself. FUNC may be
the slot (`Foo::vtable+0x20`) or a method no function has (pure
virtual). On arm64e a call's PAC discriminator names the method as first
declared: rows carry `disc` and `method`, and calls through the same
slot to other methods are left out, with a note.

| Field | Meaning |
|---|---|
| `from`, `loc`, `kind` | the call site |
| `slot`, `vtable` | a virtual call's slot; a qualified call's (`super::free()`) vtable |
| `disc`, `method` | arm64e: the discriminator and the method it names |
| `maybe` | a virtual call nothing settles: it may call another class's method at that slot |
| `send` | an Objective-C message: `stub` (through the selector's stub), `msgSend` (`objc_msgSend` itself) or `super` |
| `method`, `maybe` | a message's: the method its receiver's class has, here or in another image; `maybe`, that it may reach another one |
| `line`, `arg0`, `arg1`, … | with `--args`: the call's line of the C, and its arguments; a constant as its value, a choice as `5 or 0x12`. A message's are what its selector takes, after its `receiver` |

```console
$ gd find calls AGXFirmware::bootFirmware
[gd] 20 calls through the same slot left out: their PAC discriminator names another method
from=fffffe0008e2d88c  loc=AGXAccelerator::systemDidWake+0x144  kind=computed_call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
from=fffffe0008e4019c  loc=AGXAccelerator::createHardwareMappingsAndBootFirmware+0x764  kind=computed_call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
$ gd find calls save: --args -f 'loc ~ save:as:'
from=000000e4  loc=-[Store save:as:]+0x30  kind=unconditional_call  send=stub  method=-[Store save:]  maybe=true  line=10  receiver=self->_next  arg0=param_3
from=00000104  loc=-[Store save:as:]+0x50  kind=unconditional_call  send=stub  method=-[Store save:]  maybe=true  line=12  receiver=self  arg0=(int)IVar1
```

## Annotations

Writes stay in the bridge until a save (`gd save`, `gd close`); `gd
undo` takes them back.

### gd lvar

| Command | Does |
|---|---|
| `gd lvar ls FUNC` | the function's variables and arguments, as `dec` names them: `name`, `type`, `kind` (`arg`, `local`), `arg`, `storage`, `comment` |
| `gd lvar rename FUNC VAR NAME` | rename one: VAR is its name, `aN` for the Nth argument, or its place, `storage` with a register's first use after it (`EAX:4@+0x18`) |
| `gd lvar retype FUNC VAR TYPE` | set its type |
| `gd lvar cmt FUNC VAR TEXT` | comment it, beside its declaration in `dec`; `''` removes the comment |

```console
$ gd lvar ls AGXArmFirmware::bootFirmware --limit 3
this  type=AGXArmFirmware *  kind=arg  arg=1  storage=x0:8 (auto)
iVar1  type=int  kind=local  storage=HASH:00000000:4
iVar2  type=int  kind=local  storage=w0:4
```

### gd cmt

| Command | Does |
|---|---|
| `gd cmt ls [PATTERN] [--all]` | comments: `address`, `loc`, `kind`, `text` (`--all`: the loader's on file metadata and Linux's at its traps too) |
| `gd cmt set ADDR TEXT [--kind K]` | set a comment |
| `gd cmt rm ADDR [--kind K]` | remove the comments at ADDR, or one kind |

Kinds: `line` (end of line, the default), `repeatable`, `func` (above the
function, in its C too), `dec` (above the line, in the C too), `post`. For
an ADDR inside an instruction the comment goes on that, and a note says so.

### gd tag

| Command | Does |
|---|---|
| `gd tag add ADDR TAG…` | tag a function, or any address: `decoded`, `todo`, `hw.power` |
| `gd tag rm ADDR [TAG…]` | remove tags (none named: all of them) |
| `gd tag ls [TAG]` | the tagged addresses (`address`, `loc`, `tags`); TAG: those with it |

`gd fn ls -f 'NOT tags'` lists the functions not tagged yet.

### gd patch

| Command | Does |
|---|---|
| `gd patch bytes ADDR HEX` | write bytes |
| `gd patch nop ADDR [-n N]` | replace N instructions with NOPs |
| `gd patch asm ADDR INSN` | assemble instructions (`;` between them), NOPs after the last |
| `gd patch ls` | the patched ranges: `address`, `size`, `loc`, `file_offset`, `patched`, `original` |
| `gd patch rm ADDR [LEN]` | revert the patched range holding ADDR, or LEN bytes from it |
| `gd patch export FILE [--force]` | write the imported binary with the patches applied; `--force`: over a FILE that exists, but never over that binary itself |

- A patch over code clears the instructions it touches, writes the bytes
  and disassembles them again, so `dis` and `dec` see the new code: also
  what comes after, as far as a longer or shorter instruction moves the
  next one's start. A note says where bytes are left that are no code.
- A function is the code it runs: what a patch leads to becomes code of it,
  and what nothing leads to any more is none of it. One that has a way out
  by the patch returns from then on, and one that lost its last doesn't,
  unless you said so of it (`fn noret`); a note names them.
- `patch rm` restores the instructions with what analysis and you had said
  of them: references, where a computed call or a switch goes, a call that
  never returns (unless `fn noret --off` has been said of what it calls since).
  Patches and `fn noret` can be taken back in any order. With both in the
  same code that may leave a difference, as a note says then; `gd undo`
  leaves none.
- Patched instructions next to each other are one range.
- A patch over data keeps the data's type.
- `patch nop` assembles a NOP for the address's own mode (ARM or Thumb,
  RISC-V compressed) and checks it decodes as one; it writes all of them
  or nothing.
- `patch asm` assembles each instruction where it lands and fills the
  rest of the last instruction it replaces with NOPs. Write it in the case
  `dis` prints: `MOV ESI,0x1` on x86, `mov w0,#0x1` on ARM64. A function's
  or a label's name is its address; an import's is that of the file's stub
  for it, and refused where there is none. Write an address with its 0x: a
  number that starts with 0 is C's octal, and refused. Ghidra builds
  its assembler for a language on first use (x86-64: over a minute).
- `patch asm` refuses an instruction of whose bits Ghidra doesn't know all,
  as ARM64's `fmlal v0.4S,v1.4H,v2.H[0x1]`, much of AVX-512, and any it has
  tried for 20 seconds: write those with `patch bytes`.
- `patch export` writes the original file with only the patches on top;
  what the loader changed at import (relocations, GOT slots pointing at
  Ghidra's EXTERNAL stubs) stays as the file has it. A note names the
  patches over relocations: the file still has those, so what links or
  loads it writes over them.
- Where the loader wrote at import, `original` is what it wrote, and
  `patch rm` puts that back.

### gd undo

`gd undo [-n N]` undoes the last N writes, `--redo` brings back what an
undo took back, and `--list` lists the writes since the program opened or
was last saved, newest first (`n`, `write`).

### gd export

`gd export [--for OTHER] [--out FILE] [--force]`: what you set in the
program, as the gd commands that set it again. `gd batch FILE` runs them on
another import of the same binary: a `--fresh` one, or a colleague's.

```console
$ gd export --out kext.gd
4 commands to kext.gd
$ cat kext.gd
# gd export of kext (sha256 5f0e…)
type create 'struct __fixed(0xb4c0) AGXAccelerator;'
type create 'struct __fixed(0xb4c0) AGXAccelerator { __at(0x0) AGXAccelerator_vtbl *vtbl; __at(0x550) AGXFirmware *fw; };'
sym rename 0xfffffe0008ea3c10 make_firmware
cmt set 0xfffffe0008e852a0 --kind func 'loads the firmware, then waits for it'
```

- It holds patches, functions made and removed, types, names, prototypes,
  the types of data (`type apply`), variables, comments, tags, and what
  never returns (`fn noret`). What the
  import and its analysis made is left out, so an untouched program has
  none.
- What you deleted (a comment of the loader's, a type) isn't in it, but
  for functions. Nor is the new name of an import, or a comment on a
  structure's member, which Ghidra's GUI sets.
- The order is always the same, so the file goes well in git.
- `--out` won't write over a FILE that is another binary's export, or that
  holds a setting this program lacks: replay it first, or `--force`.
- Only programs this gd imported have the record it needs of what the
  analysis made.

`gd export --for OTHER` writes them for another build of the binary: each
address is moved to its match there, as `gd diff prog` finds it. Run them
with `gd -d OTHER batch FILE`.

- What is set on a function (its name, prototype, comment, tags) goes to
  its match, changed or not. What is set inside one (comments, variables,
  labels) goes only when the code is the same.
- A name goes unless the function there has a symbol of its own; where
  yours took the place of a symbol both builds have, it goes too. A name
  someone gave there stays.
- Types go as they are: a structure that changed needs your eyes.
- Left out, and counted in a note and in the file's second line: what is
  on a function with no match or a match under 0.5, or inside one that
  changed; data; patches; functions made and removed.

## Tools

### gd diff

| Command | Compares |
|---|---|
| `gd diff fn FUNC [FUNC_B] [--vs OTHER] [-U N] [--normalize] [--stat]` | the C of two functions: a unified diff (`-U N`, `--unified N`: its lines of context) |
| `gd diff fn FUNC [FUNC_B] --vs OTHER --depth N` | the functions it calls too, N calls deep: a row for each whose C differs |
| `gd diff data ADDR LEN [--vs OTHER] [--vs-addr ADDR] [--as TYPE]` | two byte ranges: the runs that differ, or value by value |
| `gd diff prog --vs OTHER` | every function with OTHER's, another build of the program |
| `gd diff images [IMAGE] --vs OTHER` | two kernelcaches: the kexts OTHER changed, or the functions of one it did |
| `gd diff addr ADDR... --vs OTHER` | where addresses here are in OTHER |

- `diff fn`: FUNC_B in this program, or FUNC in `--vs`. `--normalize`
  masks what differs between builds without changing logic: address-made
  names (`FUN_…`, `PTR_x_…`), address-sized constants, and the
  decompiler's temporaries (`uVar12`, `local_28`, renumbered in order of
  use). `--stat` prints the similarity and the lines added and removed.
  `-o json`: `a`, `b`, `similarity`, `added`, `removed`, `diff`.
- `diff fn --depth N`: FUNC with FUNC_B (without one, the function
  `diff prog` matches it with), and what each calls, N calls deep, paired
  as `diff prog` matches it. Rows are `name`, `depth`, `status`
  (`changed`, `only here`, `only there`: the other doesn't call it so
  near; `no C here`, `no C there`, or `no C` of either: `error` says why),
  `similarity`, `added` and `removed`, of the C as `--normalize` has it, a
  function matched having one name on both sides. A note counts those that
  are the same, an import on both sides too.
- `diff data` rows: `offset`, `address`, `other_address`, `size`,
  `bytes`, `other_bytes`. `--as ptr` compares slot by slot by what each
  pointer points to, so a table moved by a relink shows only real changes
  (`value`, `other_value`). No difference prints `the N bytes are the
  same`.

#### diff prog

Matches every function with OTHER's, by the symbols both have and by the
code: its instructions with addresses masked, the functions and the data
it refers to, who calls it, its slot in a vtable, its place among its
neighbours. A row for each function of either program:

| Field | Meaning |
|---|---|
| `name`, `address`, `other`, `other_address` | the function here, and there |
| `similarity` | the share of their instructions both have, addresses masked |
| `confidence` | how sure the match is: under 0.5, check it |
| `changed` | the code differs, addresses masked; not what it refers to, as a text |
| `numbers` | it differs only in numbers it moves into registers or memory, most often a source line's |
| `renamed` | both have a symbol, and not the same one: a rename, or a wrong match |
| `step` | what matched them: `symbol`; `code`, the same; `calls`, from the same place; `slot`, of a vtable; `table`, of functions; `order`, between the same neighbours; `similar` |
| `only` | `this` or `other`: the function is in one of the two |
| `import` | an import, a function or data, that one of the two has alone; it has an address if code there jumps to it |

- The functions of one program alone come first, then the changed, those
  in `numbers` alone last, the least alike first. `-f 'changed and not
  numbers'` keeps those to read.
- A change that isn't in the code doesn't show: a string's text, a
  table's values.
- The answer is kept until either program changes: the next `diff prog`,
  `diff addr`, `diff fn --depth` or `export --for` on the pair has it at
  once.

#### diff addr

Takes addresses and names ([targets](SYNTAX.md#targets)), `-` for one a
line on stdin, and prints a row for each, in order.

| Field | Meaning |
|---|---|
| `input` | what was asked, when it isn't the address |
| `address`, `loc` | the address here |
| `other`, `other_address` | what is there in OTHER, and where |
| `how` | how it was found; none: it wasn't |
| `similarity`, `confidence`, `changed`, `numbers`, `renamed` | its function's match, as `diff prog` has it |

| `how` | The address is |
|---|---|
| `match` | a function: its match's entry |
| `slot` | a virtual method: the one in its slot of its class's vtable |
| `insn` | an instruction, and the one there it matches |
| `near` | one with no match: the nearest one before it that has |
| `name` | data or an import: the same symbol's |
| `refs` | data with no symbol: what the matched code refers to in its place; `confidence` is the share of the references that say so |

A function matched with a confidence under 0.5 gives no address.

#### diff images

`gd diff images --vs NEW -d OLD` compares two kernelcache files, each image
with itself in the other build, in seconds and with no Ghidra. A
file names a side, or an alias opened from one (a kext's too: the whole
kernelcache it is in). A row for each image that differs, the most
changed first:

| Field | Meaning |
|---|---|
| `image` | its bundle id |
| `changed`, `numbers` | functions whose code changed or what they call; those that differ in numbers alone |
| `only_here`, `only_there` | functions one side has alone |
| `functions` | how many it has |
| `only` | `this` or `other`: the image is in one of the two |

`diff images IMAGE --vs OTHER` lists that image's functions that differ:

| Field | Meaning |
|---|---|
| `name`, `address`, `other_address`, `size` | |
| `other` | its name there, when it is another |
| `similarity` | the share of their instructions both have |
| `confidence` | how sure the match is, 0.5 to 1, when neither a symbol nor the code itself says it |
| `changed` | `code`; `calls` (the same instructions, calling another function); `numbers` |
| `numbers` | the numbers that changed, `100 -> 103` |
| `only` | `this` or `other`: the function is in one of the two |

- A function's code is compared with its addresses masked, so a relink
  shows none. `numbers` means it differs only in those it moves into
  registers, most often a source line's.
- Functions are matched as `diff prog` does it, from what the files hold.
  One with no match surer than 0.5 is `only` its side's. What they read
  (strings, tables) isn't compared.
- To see a change in C, open the kext out of both kernelcaches (`gd open
  NEW --kext BUNDLE --name new`), then `gd diff fn F --vs new`.

```console
$ gd diff images --vs kc_273 -d kc_1483 --limit 2
[gd] 334 images in both: 332 differ, 2 have the same code (what it reads, strings and tables, isn't compared); `gd diff images IMAGE --vs kc_273` lists one's functions
image=com.apple.kernel  changed=14346  numbers=216  only_here=2643  only_there=3977  functions=21747
image=com.apple.iokit.IO80211Family  changed=6584  numbers=7  only_here=573  only_there=4089  functions=9657
$ gd diff images AGXG15C --vs kc_273 -d kc_1483 -f 'changed = numbers' --limit 1
[gd] com.apple.AGXG15C: 1028 functions the same, 1277 changed, 409 only here, 633 only in kc_273
fffffe0008e302dc  AGXAccelerator::halIsSmartidleOffEnabled  (12)  other_address=fffffe0008b51510  similarity=0.667  confidence=1.0  changed=numbers  numbers=0 -> 1
```

### gd java

`gd java 'CODE'`, `gd java -F FILE [-- ARGS]` (`--file`) or `gd java -`
(stdin): run Java statements on the program. `gd help java` prints the
helpers. On a small ELF:

```console
$ gd java 'functions().stream().map(f -> row("name", qualified(f), "address", f.getEntryPoint(),
    "params", f.getParameterCount())).toList()' --sort -params --limit 3
00401000  _init  params=1
00401030  printf  params=1
00401020  FUN_00401020  params=0
$ gd java 'row("base", p.getImageBase(), "blocks", blocks().size())'
base    00400000
blocks  34
```

**The answer** is the last expression's value, with or without its `;`, or
what a `return` gives:

| Value | Prints as |
|---|---|
| a list of maps, or of records | rows, so the [list options](SYNTAX.md#list-options) apply |
| a map, or a record | one object |
| anything else | text: a string bare, a list as JSON (`-o json`: all of it JSON) |
| null, a call that returns nothing, an assignment | nothing |

A list is any `Iterable`, `Iterator`, `Stream` or array. In a row, a
function or a symbol is its name, an address as gd prints it, bytes hex.

**In scope** without an import: `java.base` (`java.util`, `java.util.stream`,
`java.nio.file`, …), Ghidra's `ghidra.program.model.*` packages, its
decompiler, demangler, tasks, exceptions and function, label and disassembly
commands, and:

| Helper | Is |
|---|---|
| `p` | the program (`currentProgram` in a GhidraScript) |
| `monitor` | the job's monitor, for the Ghidra calls that take one |
| `args` | the words after `--`; paths (`./x`, `../x`, an existing file) made absolute |
| `resolve(t)` | the `Address` of a [target](SYNTAX.md#targets) or an offset; an `Address` as it is |
| `func(t)` | the `Function` a target names, or the one holding it |
| `addr(x)`, `hx(v)` | `"00101159"`, `"0x10"` (a negative number: the bits of its type) |
| `loc(a)` | `"main+0x2c"` |
| `qualified(f)` | the name of a function, a symbol or what is at an address, as gd prints it |
| `row(k, v, …)` | a map without its empty fields: null, `""`, false, an empty list |
| `functions()`, `blocks()` | the functions `fn ls` lists, by address; the memory blocks |
| `decompile(f)` | the C of a function, as `dec` prints it |
| `print(x)`, `println(x)`, `printf(…)` | to stdout, before the answer, also when the code fails; `System.out` is the same |

- The code may have its own imports (first), methods, classes and records.
  A method sees `p`, `args` and the helpers, not the code's variables.
- An error names the line, and a name that isn't there gets the close
  ones, with what they take:

  ```console
  $ gd java 'for (Function f : functions()) {
    println(f.getNam());
  }'
  error: line 2 (`println(f.getNam());`): cannot find symbol: method getNam() in variable f of type Function
    tip: Function.getName(boolean) -> String
    tip: Function.getName() -> String
  ```

- What the code writes is one transaction: one `gd undo` takes it back
  (`undo --list`: `Run Java: ` and the code's first line, or its file). An
  exception or Ctrl-C rolls it back. Transactions the code starts itself
  are part of it.
- Ctrl-C stops any loop or recursion of the code's own, `while (true) {}`
  too. One call into Ghidra or Java that takes no `monitor`, or isn't given
  it, runs to its end first.
- The code runs in the bridge, so a relative path in it is not the
  caller's: pass paths after `--`. `System.exit` is an error (it would end
  the bridge); `return` ends the code.
- A call that throws a checked exception goes in a `for` loop: Java's
  lambdas can't throw one.
- The bridge compiles it: one to two seconds for the first code a bridge
  gets, about 0.1 s for the next ones (December 2026). The last 64 stay
  compiled while the bridge runs, and run again in milliseconds.

### gd script

| Command | Does |
|---|---|
| `gd script run FILE [--expect PATH[:MIN_ROWS]] [--allow-empty] [-- ARGS]` | run a GhidraScript on the program |
| `gd script ls [PATTERN]` | scripts: `scripts_dir`'s, then Ghidra's own (`name`, `bundled`, `description`) |

[Scripts](USAGE.md#scripts) has the details.

### gd batch

`gd batch [FILE] [--keep-going]` runs gd commands from a file or stdin.

```sh
gd batch steps.txt          # or stdin: - or nothing
awk -F'\t' '{print "sym rename", $1, $2}' labels.tsv | gd batch
```

One command per line, as a shell would run it (its own `-d`, `-o`), with or
without the leading `gd`: `'…'`, `"…"` and `$'line\nbreak'` quote, and a word
starting with `#` begins a comment. Each output, an empty one too, comes under
a `# LINE` header, so it stays with its command. Output streams line by line
over one bridge connection.

A failing line stops the batch; `--keep-going` runs the rest and lists the
failed lines at the end. Ctrl-C stops both; a reader that ends (`gd batch
steps.txt | head`) stops neither.

## Setup

### gd cfg

| Command | Does |
|---|---|
| `gd cfg`, `gd cfg ls` | every setting: `key`, `value`, `source`; and the JDK in use. In JSON also `env`, the variable that sets it, and `about` |
| `gd cfg get KEY` | one setting's value |
| `gd cfg set KEY VALUE [--local]` | set it in the global file, or the workspace's |
| `gd cfg unset KEY [--local]` | remove it |

[Usage](USAGE.md#settings) lists the keys.

### gd doctor

Check Ghidra, the JDK, that the bridge compiles, the plugin in Ghidra's
GUI (`-`: not installed), the running bridges and project locks.
`--clear-stale` removes locks and endpoint files nothing holds.

### gd setup

Download the latest Ghidra into `~/.local/share/ghidra`, or DIR (`--dir
DIR`). Its last line says whether gd runs this one, or finds another first
and how to set it. A release's binary has the command, and one [built with
the feature `setup`](INSTALL.md#without-a-ghidra).

### gd gui

| Command | Does |
|---|---|
| `gd gui install` | put gd's plugin into Ghidra's GUI, as `Extensions/gd` in Ghidra's settings directory for its version; gd then works on the project open there ([Usage](USAGE.md#ghidras-gui)). Ghidra loads it as it starts. Again after an upgrade of gd or Ghidra |
| `gd gui uninstall` | take it out again: gd's files, nothing else |

### gd help

`gd help COMMAND` prints a command's options and examples (`gd help xref
to`); `gd help targets|filter|formats|java|workspace` the syntax.
