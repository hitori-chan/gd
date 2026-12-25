# Guide

Reverse engineering with gd, by task: which command answers a question,
and what its answer can't see. [Commands](COMMANDS.md) lists every
option and field, [Syntax](SYNTAX.md) the forms of a target or a filter,
and [Usage](USAGE.md) covers programs, Ghidra processes and long commands.

Most examples are from an arm64e kext (a macOS kernel extension), the GPU
driver of an Apple silicon Mac, in two builds: an address or an offset may
differ from one example to the next. gd comes without it; from a Mac's
kernelcache of your own you get one like it with [`gd open kernelcache
--kext AGXG15C`](#read-a-kernelcaches-kext). The output is what a pipe
gets; on a terminal, lists are tables.

- **Start**: [which command](#which-command), [how gd
  answers](#how-gd-answers), [a new binary](#get-started-on-a-binary), [a
  kernelcache's kext](#read-a-kernelcaches-kext), [a system
  library](#read-a-system-library), [a Linux
  module](#read-a-linux-module)
- **Read**: [a function](#read-a-function), [Go](#read-a-go-program),
  [Objective-C](#read-an-objective-c-program)
- **Find**: [callers](#find-who-calls-a-function), [virtual
  calls](#find-virtual-calls), [C++ classes](#work-with-c-classes),
  [external methods and system
  calls](#find-external-methods-system-calls-and-mig-routines), [memory
  accesses](#find-what-reads-and-writes-memory), [code and
  data](#search-code-and-data), [call
  arguments](#collect-the-arguments-a-function-is-called-with)
- **Work**: [names and types](#record-what-you-learn), [an
  export](#keep-your-work-across-rebuilds), [builds
  compared](#compare-two-builds), [patches](#patch-a-binary),
  [scripts](#script-ghidra)
- **Look up**: [common mistakes](#common-mistakes), [quick
  reference](#quick-reference)

## Which command

`F` is a function and `ADDR` an address: a name or a hex address
([every form](SYNTAX.md#targets)).

| To find | Run |
|---|---|
| what is at an address | [`addr ADDR`](COMMANDS.md#gd-addr) |
| what a function does | [`dec F`, `dis F`](#read-a-function) |
| who calls a function, and what it calls | [`find calls F`, `cg callers F`, `cg callees F`](#find-who-calls-a-function) |
| who sends a selector | [`find calls sel:`](#read-an-objective-c-program) |
| a class's vtable, methods, members | [`class get`, `class slots`, `class fields`](#work-with-c-classes) |
| what a process can ask of a driver | [`class external`](#find-external-methods-system-calls-and-mig-routines) |
| who reads or writes a member | [`xref to STRUCT.member`](#a-structures-member) |
| who reaches memory through a pointer | [`xref to '*(g + 0x7a8)'`](#memory-through-a-global-pointer), [`xref to '*($p + 0x280)'`](#an-offset-from-any-pointer) |
| what a function writes, in order | [`fn mem F --depth 2`](#a-functions-accesses) |
| the arguments of every call | [`find calls F --args`](#collect-the-arguments-a-function-is-called-with) |
| a constant, string, instruction or line of C | [`find const`, `find str`, `find insn`, `find c`](#search-code-and-data) |
| typed values in memory | [`mem read ADDR --as TYPE -n N`](COMMANDS.md#gd-mem) |
| what changed between builds | [`diff images`, `diff prog`, `diff fn`, `diff data`](#compare-two-builds) |

To set a name, type or comment: [`sym rename`, `type apply`, `cmt set`,
`tag add`](#record-what-you-learn).

## How gd answers

- **stdout has the answer.** In a pipe, a list has every row, one a
  line: address, name, (size) and value bare, the rest `key=value`;
  `no results` when there are none. `-o jsonl` suits a program that
  parses ([the formats](SYNTAX.md#output-formats)).
- **stderr has what qualifies it**: `[gd] …` notes (a guess, a list
  cut, calls left out), and `error: …` with a `tip:` line for each way
  on. Keep it (`2>&1`) when another program reads the answer.
- **Rows name places as `loc`**, `name+0x2c`, which every command takes
  as an argument.
- **The exit code** is 0 for an answer, an empty one too ([the
  others](SYNTAX.md#exit-codes)).

### Narrow and combine answers

Every command that prints rows takes the same [list
options](SYNTAX.md#list-options), and commands feed each other:

| To | Run |
|---|---|
| keep some rows | `-f 'size > 4000 AND name ~ init'` ([filters](SYNTAX.md#filters)) |
| keep some columns | `--fields address,name` |
| see a list's top | `--sort -size --limit 10` |
| count | `--count` |
| get one column, bare | `--fields name -o ids` |
| describe many addresses | `gd addr A B C` |
| write many functions' C | `gd fn ls X \| gd dec - --out c/` |
| run many commands, one a line | [`gd batch FILE`](COMMANDS.md#gd-batch) |

## Get started on a binary

```sh
mkdir agx && cd agx
gd open ~/samples/AGXG15C_1483.macho --name kext   # import, analyse, recover: once
```

The import makes a Ghidra project named after the directory and records the
program in `./.gd.toml`; later commands find it from there and its
subdirectories (one in a directory anyone may write to, such as `/tmp`,
counts there alone). Analysis takes a minute or two for a 1.2 MB kext,
once; then a command takes milliseconds plus Ghidra's work.

The first program opened in a directory is what commands there use. `-d
NAME` picks another for one command ([The
workspace](USAGE.md#the-workspace)). Then look around:

```sh
gd info                              # format, processor, counts
gd fn ls firmware --fields address,name,size
gd fn ls -f 'size > 4000' --sort -size --limit 10
gd class ls AGXArmFirmware
gd str ls timeout                    # strings
gd mem map                           # memory blocks
```

```console
$ gd fn ls firmware --fields address,name,size --limit 3
fffffe0008e302f4  AGXAccelerator::setupFirmwareMapper  (8)
fffffe0008e30338  AGXAccelerator::postBootFirmware  (8)
fffffe0008e305cc  AGXAccelerator::populateInitSequenceFirmware  (8)
```

### Code Ghidra missed or misread

**Code no function holds** can't be decompiled; the error gives the `gd fn
create` that makes a function. The [recovery passes](PASSES.md) make most
of them. To make the rest:

```sh
gd fn gaps -f 'NOT padding'                             # code no function holds
gd fn gaps -f 'NOT padding' -o ids | gd fn create -     # a function of each, in one undo point
```

**A function holding others' entries**, which a call or an export reaches:
`gd fn get F` lists them as `inside`, and `gd fn create ADDR` makes one of
its own.

**A call that never returns**, which Ghidra goes on after, or one it
wrongly stops at: `gd fn noret F` says that F never returns, and `--off`
that it does. Its callers follow.

**A raw image** is in no format Ghidra knows, so name the language and
the address it runs at, then make a function where its code starts:

```sh
gd open fw.bin --language ARM:LE:32:Cortex --base 0x8000000
gd fn create 0x8000101               # odd: Thumb code
gd open fw.bin --analyze             # and what it leads to
```

## Read a kernelcache's kext

```sh
gd open kernelcache --kext AGXG15C          # one kext, under the name AGXG15C
gd sym copy kernelcache                     # names its calls into the kernel
gd dec AGXAccelerator::start
gd class slots AGXAccelerator               # inherited methods by name, too
```

A kext out of a kernelcache holds addresses in the kernel and in other
kexts, and no names for them: `sym copy` takes those from the file's
symbols, so the C reads `_IOLog(…)`. A kext taken out by another tool
gets them the same way.

## Read a system library

macOS and iOS have their libraries in the dyld shared cache alone: a file,
`dyld_shared_cache_arm64e`, and tens of subcaches beside it (on a Mac
under `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld`).

```sh
gd open dyld_shared_cache_arm64e --image MultitouchSupport   # one library
gd sym copy dyld_shared_cache_arm64e                         # names what it uses of the others
gd fn ls MTAHTSupport                                        # an Objective-C class's methods
```

```c
pMVar1 = [super init];
if (pMVar1 != (MTAHTSupport *)0) {
  IVar2 = _objc_alloc(_PTR__OBJC_CLASS___NSBundle);
  IVar2 = [IVar2 initWithPath:@"/System/Library/PrivateFrameworks/AppleHIDTransportSupport.framework"];
  pMVar1->_bundle = IVar2;
```

Before `sym copy` each of those calls is a `func_0x…`: a library calls
another through stubs outside both. The types of its Objective-C methods
stay in the cache, so `self` is a `param_1`; the rest is as in [Read an
Objective-C program](#read-an-objective-c-program). [`gd
open`](COMMANDS.md#gd-open) has what is taken out of the cache and what
isn't.

## Read a Linux module

```sh
zstd -d /usr/lib/modules/$(uname -r)/kernel/drivers/md/dm-mod.ko.zst -o dm-mod.ko
gd open dm-mod.ko --btf /sys/kernel/btf/vmlinux   # the running kernel's types
gd dec dm_table_get_size
```

```c
sector_t dm_table_get_size(dm_table *t)

{
  sector_t sVar1;

  sVar1 = 0;
  if (t->num_targets != 0) {
    sVar1 = t->highs[t->num_targets - 1] + 1;
  }
  return sVar1;
}
```

A module has the prototypes of its functions and the types they use, even
stripped, but not those of its kernel: `--btf` names the kernel, by the
`vmlinux` of the same build for a module from elsewhere. Without it `t` is a
`param_1`, and `t->num_targets` is `*(int *)(param_1 + 0xd0)`. A kernel's own
`vmlinux` and an eBPF program's object file need no option.

With the types a member can be looked for, too ([more on
that](#a-structures-member)). Of its 68 uses, the one that writes it:

```console
$ gd xref to dm_table.num_targets -f 'kind = write'
from=0010a271  loc=dm_table_add_target+0x201  kind=write  line=110  text=t->num_targets = uVar5 + 1;
```

- Where a driver goes from a member to the structure around it
  (`container_of`), the C has an element beside the pointer: `work[1].func`
  is at the right address, but no `func`. Rows for it have an `element`:
  `gd xref to work_struct.func -f 'NOT element'` leaves them out. The
  structure itself is there by its name (`gd type ls`, `gd type get`).
- A function the compiler made another of (`dm_call_pr.isra.0`) has no
  prototype in there: its parameters are no longer the source's.
- `WARN_ON` and `BUG_ON` have their file and line as a comment. Code behind a
  static key, or that a fault leads to, isn't in the C: `dec` says where it
  is, and `gd dis` shows it.
- The first `find c` or `xref to` a member decompiles the module, 18 s for
  this one's 354 functions; the next is quick.

## Read a function

```sh
gd dec AGXArmFirmware::bootFirmware                 # the C
gd dec AGXArmFirmware::bootFirmware --grep timeout -C 2
gd dec AGXArmFirmware::bootFirmware --lines 40:80
gd dec --at fffffe0008e852cc                        # the statement an address is in
gd dis AGXArmFirmware::bootFirmware+0x2c -C 5       # the instructions around an address
gd lvar ls AGXArmFirmware::bootFirmware             # its variables, as dec names them
gd xref from AGXArmFirmware::bootFirmware           # what it calls and reads
```

A window numbers its lines, so the next command can ask for the lines
around them. `--at` marks the statement holding an address, the one a
crash log, a `find` hit or a `dis` line gives:

```console
$ gd dec --at fffffe0008e852cc -C 1
// AGXArmFirmware::bootFirmware @ fffffe0008e852a0
   20    *puVar6 = 0;
>  21    iVar2 = (**(code **)(**(long **)&this->field_0x15f8 + 0x888))
   22                      (*(long **)&this->field_0x15f8,*(undefined8 *)&this->field_0x1618);
```

`--addr` prints each line's address in front of it. A list of functions
decompiles in one call: `gd fn ls -f 'name ~ init' -o ids | gd dec -
--out init/` writes a file per function.

`gd addr ADDR` says what is at any address: the function or data item
holding it, its block and file offset, the value there, its references:

```console
$ gd addr fffffe0007c4e0b0 -o table
fffffe0007c4e0b0  AGXAcceleratorG15X::vtable+0x10
  block    __const+0xb6d0  r--  file 0xd27d0
  data     pointer @ fffffe0007c4e0b0 = fffffe0008ea3a14 -> AGXAcceleratorG15X::~AGXAcceleratorG15X
  symbol   AGXAcceleratorG15X::vftable
  refs_to  1
```

Every `loc` gd prints goes back in as an address: `gd xref to
AGXAcceleratorG15X::vtable+0x10` finds the code that stores the vtable.

## Find who calls a function

```sh
gd xref to AGXAccelerator::initFirmwareKext          # calls, jumps, data references
gd cg callers AGXAccelerator::initFirmwareKext --depth 3 -o tree
gd find calls getenv                                 # an import: its stubs' callers
gd find calls AGXFirmware::bootFirmware              # direct and virtual
gd find calls setObject:forKey: --args               # the Objective-C messages with a selector
```

A virtual call loads its slot and refers to no function: gd finds it by
the slot, and by the discriminator on arm64e. `xref to`, `cg` and `find
calls` all have them; `maybe` marks one that may call another class's
method at that slot:

```console
$ gd xref to AGXArmFirmware::bootFirmware
[gd] 20 calls through the same slot left out: their PAC discriminator names another method
from=fffffe0007c468c8  loc=AGXArmFirmware::vtable+0x1a0  kind=data  vtable=AGXArmFirmware::vtable  slot=0x190
…
from=fffffe0008e2d88c  loc=AGXAccelerator::systemDidWake+0x144  kind=computed_call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
from=fffffe0008e4019c  loc=AGXAccelerator::createHardwareMappingsAndBootFirmware+0x764  kind=computed_call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
```

The data references are the vtables holding it. A slot is its offset
from the vtable's address point, two words past the vtable's start (where
`loc` counts from): on 64-bit, `Foo::vtable+0x1a0` is slot 0x190, the
constant in the C of a call on an object whose class isn't known:
`(**(code **)(*p + 0x190))(p)`.

## Work with C++ classes

```sh
gd class ls AGXCLChannel                 # classes, bases, sizes, vtables
gd class get AGXArmFirmware              # one class, and the classes derived from it
gd class slots AGXArmFirmware            # its vtable, slot by slot
gd mem read AGXArmFirmware::vtable+0x10 --as ptr -n 8
```

gd finds classes three ways:

- **RTTI.** A stripped C++ binary keeps what `dynamic_cast` needs, the
  Itanium ABI's typeinfo objects (GCC, Clang) or Microsoft's (Visual
  Studio, clang-cl): every class it defines, its bases, its vtable. Rows
  carry `typeinfo`. Where an object's vtable pointer points gets a label,
  so a constructor's C says whose it is: `*param_1 = &io::File::vftable`.
  One for a second base is `io::File::vftable_for_Writer`. In the Itanium
  ABI that is two words into `io::File::vtable`, from whose start rows
  count.
- **Vtable symbols.** A binary built without RTTI (a kext) names its
  vtables (`__ZTV14AGXArmFirmware`): the classes and their vtables, no
  bases.
- **IOKit registrations.** In a kext or the kernel each class registers
  its metaclass in a static initializer:
  `OSMetaClass::OSMetaClass(&C::gMetaClass, "C", &Base::gMetaClass,
  sizeof(C))`. gd reads the calls' arguments: the base (`bases`) and the
  object's `size`, also for a class whose vtable the compiler left out (an
  abstract one), which gets a row with only those. Each class's
  `C::MetaClass` is not a row of its own: its vtable is the class's
  `metaclass`.

```console
$ gd class ls AGXCLChannel
class=AGXCLChannel  bases=AGXChannel  size=504  metaclass=fffffe0007c43cb0
class=AGXCLChannelG15  bases=AGXCLChannelGen2  size=504  vtable=fffffe0007c4c5a8  slots=70  metaclass=fffffe0007c4c7f0
class=AGXCLChannelGen2  bases=AGXCLChannelSKU  size=504  metaclass=fffffe0007c44188
class=AGXCLChannelSKU  bases=AGXCLChannel  size=504  metaclass=fffffe0007c43db8
```

A base in another image is named only when the program names its
`gMetaClass` (an object file's import; a kernelcache's kext loads it from
the GOT by address).

Slot `i` is at `vtable + i × pointer size`; with GCC the first two are
the destructors (complete, deleting). A class with several bases has
`secondary` vtables. Imported methods (a base defined in a library,
`__cxa_pure_virtual`) are named by their relocation; a slot pointing
outside the program (a kext's method inherited from the kernel) shows the
address until [`gd sym copy`](#read-a-kernelcaches-kext) names it;
`--in kernel` reads names in another program without copying them:

```sh
gd mem read AGXArmFirmware::vtable+0x10 --as ptr -n 314 --in kernel
```

gd names the vtables (`C::vftable`), not the methods in them: name what you
confirm with `gd sym rename`.

## Find virtual calls

`find calls F` adds the virtual call sites of each vtable slot holding F.
`find calls Foo::vtable+0x20` takes the slot itself (a `loc` from `addr`,
`xref` or `mem read --as ptr`), also before its function has a name.

A virtual call site is an indirect call or jump through a pointer loaded
from `p + slot`, where `p` was itself loaded (the vtable pointer read from
the object): `mov rax,[rdi]; call [rax+0x10]`, `ldr x8,[x0]; ldr
x8,[x8,#0xa08]; blr x8`, a tail call `br` or `jmp` too. gd reads it from
the p-code of the instructions before the call, so it works on every
architecture, and follows a slot offset added from a register (`mov
x17,#0x750; add x16,x16,x17`). On arm64e the vtable pointer is
authenticated and checked first (`autda x16,x17; …; b.eq ok; brk #0xc472;
ok: ldr x9,[x16,#0x190]; blraa x9,x17`): the search follows the `b.eq`.

A call site names a slot, not a class: every class with a virtual
function at that slot matches, and so does a C table of function pointers
read the same way (`dev->ops->open()`). Not found: a slot index computed
at run time, or a vtable pointer kept on the stack between the load and
the call.

**arm64e names the method.** The pointer is authenticated with a
discriminator, `movk x17,#0xb2c6,LSL #48` before the `blraa`: the hash of
the mangled name of the method as first declared
(`_ZN11AGXFirmware12bootFirmwareEv`), the same for every override. gd
works out each class's candidates from the vtable symbols and the
registrations. Rows carry `disc` and the `method` it names, and the calls
through the same slot to other methods are left out, with a note:

```console
$ gd find calls AGXFirmware::bootFirmware
[gd] 20 calls through the same slot left out: their PAC discriminator names another method
from=fffffe0008e2d88c  loc=AGXAccelerator::systemDidWake+0x144  kind=computed_call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
from=fffffe0008e4019c  loc=AGXAccelerator::createHardwareMappingsAndBootFirmware+0x764  kind=computed_call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
```

`AGXFirmware::bootFirmware` has no function (it is pure virtual there):
a method may be named as a class declares it, and the rows are the calls
of it and its overrides through its slot. A method first declared in
another image (the kernel, a family kext) has candidates from what the
program knows of it: libkern's root classes' methods
(`OSMetaClassBase::release`, `OSObject::free`), the methods it imports,
and the method in a base in another image:

```console
$ gd find calls AGXArmFirmware::free
[gd] 1 call through the same slot left out: its PAC discriminator names another method
from=fffffe0008e3903c  loc=AGXAccelerator::stop+0x1150  kind=computed_call  slot=0xb0  disc=0xedc5  method=OSObject::free
```

When no call matches any candidate, every call stays, and a note gives
the discriminators gd looked for.

A kext's qualified call (`super::free()`, built with `-fapple-kext`)
goes through the named class's own vtable, its address or the GOT's: it
is listed only for that vtable's function at the slot, with `vtable`.

## Find external methods, system calls and MIG routines

What a process can call in a driver: its user clients' external methods.

```sh
gd class external                           # every one: selector, handler, checks
gd class external IOSurfaceRoot             # one client's
gd class external -f 'entitlement NULL'     # those that ask for no entitlement
gd class external -f 'selector = 9'         # the handler of one selector
```

A client's `externalMethod` picks an entry by the selector and hands it
to IOKit, which checks the caller's arguments against it and calls the
handler. gd reads the call: a table of `IOExternalMethodDispatch2022`
with its length, or the older `IOExternalMethodDispatch` of the one
selector, picked by indexing a table below a bound, by a branch or by a
`csel`. A client that picks between two tables (one for restricted
processes) has a row for each. An entry a `switch` picks, a table whose
length only memory holds, or a pointer the driver checks against bounds
of its own (RTBuddy's, built with `-fbounds-safety`) isn't read: `gd fn ls
externalMethod` lists the clients' own, for `gd dec`.

```console
$ gd class external IOSurfaceRoot -f 'selector = 4'
fffffe000b173a14  class=IOSurfaceRootUserClient  selector=4  target=IOSurfaceRootUserClient::s_lookup_surface  scalars_in=1  size_out=3176  table=fffffe0008925c70
fffffe000b175518  class=IOSurfaceRootUserClient  selector=4  target=IOSurfaceRootUserClient::s_restricted  scalars_in=1  size_out=3176  table=fffffe0008926648
```

At import a handler without a name gets one from its selector
(`AGXDeviceUserClient::externalMethod_263`), each a comment with what its
entry checks, and the tables their type, so the C and `mem read` show
them:

```console
$ gd cmt ls 'external method 9 '
fffffe00098faaf0  kind=func  text=AppleJPEGDriverUserClient::clearCoreAnalysisCounter(OSObject*, void*, IOExternalMethodArguments*)\nexternal method 9 of AppleJPEGDriverUserClient (the IOExternalMethodDispatch2022 table at fffffe0008221b38, which AppleJPEGDriverUserClient::externalMethod dispatches): in nothing, out nothing  function=AppleJPEGDriverUserClient::clearCoreAnalysisCounter
$ gd mem read fffffe0008925c70 --as IOExternalMethodDispatch2022 -n 2
fffffe0008925c70  index=0  function=IOSurfaceRootUserClient::s_create_surface  checkScalarInputCount=0x1  checkStructureInputSize=0xffffffff  checkScalarOutputCount=0x0  checkStructureOutputSize=0xc68  allowAsync=0x0
fffffe0008925c98  index=1  function=IOSurfaceRootUserClient::s_release_surface  checkScalarInputCount=0x1  checkStructureInputSize=0x0  checkScalarOutputCount=0x0  checkStructureOutputSize=0x0  allowAsync=0x0
```

In a kext out of a kernelcache whose calls into the kernel print as
addresses (macOS 15's), the call has no name until [`gd sym
copy`](#read-a-kernelcaches-kext) gives it one; that reads the tables too.
Until then `class external` lists nothing, and says so on stderr.

A kernel keeps the names of its system calls and mach traps, by number.
At import the handlers get them (`_read`), and a comment; a routine of a
MIG subsystem (Mach's generated message handlers) has no name there, and gets a comment with its message ID.
One handler for many numbers (`nosys`) has them all in its comment, and a
name only when they share it.

```sh
gd cmt ls 'BSD system call'                 # or 'mach trap', 'MIG routine'
gd cmt ls 'MIG routine 3204 '               # the handler of one message
gd mem read _sysent --as sysent -n 558
```

```console
$ gd cmt ls 'BSD system call 3,'
fffffe000c37be68  kind=func  text=BSD system call 3, read (_sysent at fffffe0007f41990): 3 arguments (12 bytes)  function=_read
$ gd cmt ls 'MIG routine 2865 '             # IOKit's io_connect_method
fffffe000beaedd4  kind=func  text=MIG routine 2865 (the subsystem of 2800–2891 at fffffe0007e7fc40): 17 argument words, a reply of at most 0x10bc bytes  function=FUN_fffffe000beaedd4
```

## Read an Objective-C program

The examples here are from a small one, `tests/fixtures/objc.o`.

```sh
gd class ls                                  # classes, superclasses, protocols, categories
gd class slots Store                         # its methods, by selector
gd class fields Store                        # its instance variables, and what touches them
gd dec '-[Store save:as:]'
gd xref to '-[Store save:]'                  # the messages that may reach it
gd find calls save: --args                   # every message with the selector, and what it passes
gd cg callers '-[Store save:]' --depth 3 -o tree
```

A method goes by the name Objective-C gives it, `-` for an instance's and
`+` for the class's own, with its category if it has one:
`-[Store(Sync) sync]`. Quote it: the brackets are the shell's too. gd
takes back what it prints.

A message names a selector, and the object it is sent to decides which
method runs. So a message is a possible call of every method with its
selector, and gd reads from the code what narrows that down: `self` in a
method, a class by its name, what `alloc` and `init` give back, `super`,
an instance variable by the class it is declared with. `method` is what the
receiver's class has, here or in another image; `maybe` marks a message
that may reach another one, since its receiver isn't known or may be of a
subclass with a method of its own:

```console
$ gd find calls '-[Store save:]'
[gd] 2 sends of save: go to another class's method (`gd find calls save:` has every one)
from=00000020  loc=_either+0x1c  kind=unconditional_call  send=msgSend  maybe=true
from=000000e4  loc=-[Store save:as:]+0x30  kind=unconditional_call  send=stub  method=-[Store save:]  maybe=true
from=00000104  loc=-[Store save:as:]+0x50  kind=unconditional_call  send=stub  method=-[Store save:]  maybe=true
from=00000170  loc=-[Disk save:]+0x2c  kind=unconditional_call  send=super  method=-[Store save:]
from=0000023c  loc=_use+0xc  kind=unconditional_call  send=stub  maybe=true
from=00000268  loc=_old+0xc  kind=unconditional_call  send=msgSend  maybe=true
```

The message at `000000e4` goes to an instance variable declared as a
`Store`, which may hold a `Disk`, a subclass with a `save:` of its own; the
one at `00000104` to `self`, which may be one too. That at `00000170` is
`[super save:]` in the subclass, and certain. The rows without `method`
don't say what they send to.

What goes to another class's method for certain is left out, as the note
says. A method of another image has no code here, but the messages to it
are there: `gd find calls '-[NSString length]'`.

The C has messages as the source would:

```console
$ gd dec '-[Store save:as:]'
// -[Store save:as:] @ 000000b4
/* WARNING: Function: _objc_retain replaced with injection: _objc_retain_fixup */
/* Function Stack Size: 0x1c bytes */

void -[Store save:as:](Store *self,SEL _cmd,int param_3,ID param_4)

{
  ID IVar1;

  self->_name = (NSString *)param_4;
  [self->_next save:param_3];
  IVar1 = [param_4 length];
  [self save:(int)IVar1];
  return;
}
```

The classes are structures, so instance variables have their names, also
in an init method, which goes on with what `[super init]` gave back
(`pNVar2->_title = …`). A constant string is `@"text"`.

Swift's own methods, and those a program adds as it runs
(`class_addMethod`), aren't in the metadata gd reads.

## Read a Go program

```sh
gd open client                           # names and types come from Go's own tables
gd fn ls '^main::'                       # the program's own functions, by package
gd dec 'main.(*Client).Sleep'            # a method, named as Go names it
gd type get main.Hello                   # a structure, with its fields' tags
```

A stripped Go program still names every function and describes its types.
Ghidra reads that for the Go versions it knows; gd reads Go 1.27's too, and
sets what Ghidra leaves out. On x86-64 and arm64, that is: of a program for
another processor Ghidra reads none of it, and gd the functions and their
names alone.

- **Parameters.** Go types only the methods an interface could call. For
  every other function gd takes them from what the compiler wrote: the
  registers its stack check stores, or the sizes kept for a stack trace. So
  a call shows the arguments it passes, no more and no fewer. Types the
  program doesn't keep are left to the decompiler; results leave no trace.
- **Tags.** A field's `json:"id"`, what the program calls it on the wire, is
  its comment.
- **The stack.** Ghidra's Go convention for arm64 says that each call moves
  the stack pointer by 8 bytes, which is wrong. gd corrects this, so a
  local variable keeps its place.

```console
$ gd type get main.Hello
struct main.Hello {
    string ID; // 0x0 json:"id"
    uint64 Session; // 0x10 json:"user,omitempty"
    string Path; // 0x18 json:"work_dir" xml:"path"
    int Plain; // 0x28
}; // size 0x30
```

Each function begins with its stack check, `while (… <= stackguard0)
runtime_morestack_noctxt();`: Go's, not the program's. `gd xref to` lists
Go's own tables among a function's references: `-f 'kind ~ call'` leaves
its callers.

## Find what reads and writes memory

Ghidra keeps references to globals only. gd finds the rest in the
decompiled C:

| You know | Target |
|---|---|
| [a structure's member](#a-structures-member) | `gd xref to AGXAccelerator.fw` |
| [a function](#a-functions-accesses), for all it accesses | `gd fn mem F` |
| a class, for all its methods access | `gd class fields C` |
| [a global's field, through a pointer](#memory-through-a-global-pointer) | `gd xref to '*(g_dev + 0x10)'` |
| [an offset from any pointer](#an-offset-from-any-pointer) | `gd xref to '*($p + 0x280)'` |

### A structure's member

Name what you find in a structure, and the decompiler uses it. A method's
`this` already has its class's structure: `open` gave it the size IOKit
registers for the class, and its vtable as the first member.

```console
$ gd type field AGXAccelerator 0x550 fw 'AGXFirmware *'
AGXAccelerator+0x550: AGXFirmware * fw
$ gd dec AGXAccelerator::systemDidWake --grep 'fw,'
// AGXAccelerator::systemDidWake @ fffffe0008e2d748
   15      (*this->fw->vtbl->enableGFXPower)(this->fw,true);
```

`fn mem` rows then carry `field=AGXAccelerator.fw`, and `gd xref to
AGXAccelerator.fw` lists the member's reads and writes in every function
whose variables have the type. `type field` fixes a C structure's layout
first, so a member goes at any offset and the others keep theirs; `gd type
create 'struct S;'` makes an empty structure to fill this way.

`class fields C` collects what all of a class's methods read and write
through `this`, one row per member: where to start with a class nothing
describes.

### A function's accesses

`fn mem` lists a function's loads and stores, each with its root
pointer and offset, traced through casts and pointer arithmetic:

```console
$ gd fn mem AGXAccelerator::systemDidWake -f 'offset = 0x550' --fields address,size,line,kind,expr --limit 2
fffffe0008e2d770  (8)  line=16  kind=load  expr=this+0x550
fffffe0008e2d7a4  (8)  line=17  kind=load  expr=this+0x550
```

```sh
gd fn mem F -f 'base = this AND kind = store' --sort offset
gd fn mem start --depth 2 -f 'kind = store'      # what it and its helpers write
gd fn mem start --via reg_write                  # each register write, in order
```

`--depth` follows the functions it calls, in order, and shows what each
call passes in place of their parameters: how a driver writes its
hardware through helpers. `cond` says what an access runs under; a call
in a loop's condition is a poll ([the
fields](COMMANDS.md#memory-accesses)).

### Memory through a global pointer

For one place in memory, whoever holds the pointer, write the access as
`dec` prints it; casts don't matter, and offsets are bytes:

```sh
gd xref to '*(g_dev + 0x10)' -f 'kind = write'   # a field of what g_dev points at
gd xref to '*(*(g_dev + 0x10) + 4)'              # through a pointer in it
gd xref to 'g_recs[$k]'                          # any element of a table
gd xref to '*(g_recs + 0x10*$k + 8)'             # that field of every record
```

To read the records themselves, give their layout inline; nothing is
stored:

```sh
gd mem read g_recs --as 'struct { u32 id; u32 flags; char name[32]; void *fn; }' -n 64
```

### An offset from any pointer

`'*($p + 0x280)'` is +0x280 from whatever pointer the code has: an
argument, a value it loaded, a call's result. It reads the C of every
function.

```sh
gd xref to '*($p + 0x280)' -f 'kind = write'
gd xref to '*($p + 0x280)' --all                 # and what an array's index may reach
```

## Search code and data

| Question | Command |
|---|---|
| Where is this constant used or built? | `gd find const 0xc08e21e84820490` |
| Which instructions do this? | `gd find insn 'msr ttbr0_el1'`, `gd find insn --regex '^MOV +W[0-9]+,#0x21'` |
| Who touches a field at this offset? | `gd find const 0x550 -f 'kind = displacement'` |
| Which switch has this case? | `gd find const 0x41313235 -f 'kind = case'` |
| Who writes this system register? | `gd find sysreg S3_6_C15_C1_5 --write` |
| Where is this text? | `gd find str 'GPU firmware' --refs` |
| Where does the C say this? | `gd find c '0x1e58)'` |
| Where are these bytes? | `gd find bytes '7f 23 ?? d5'` |
| Which code is crypto? | `gd find crypto` |
| What code is outside any function? | `gd fn gaps -f 'NOT padding'` |

A value only a register holds is found at the instruction that completes
it, followed along straight-line code: a 64-bit magic built by `movz` and
`movk`, or the vtable address point a constructor stores (`adrp`, `add`,
`add #0x10`):

```console
$ gd find const 0xc08e21e84820490
fffffe0008e87f58  register=x8  loc=AGXArmFirmware::initFirmwareData+0x6b8  kind=built  text=movk x8,#0xc08, LSL #48
```

`find str --refs` gives each hit's references:

```console
$ gd find str 'GPU firmware' --refs
fffffe000711305f  (99)  AGXk: %s:%d:%s: !!! Timeout while waiting for the GPU firmware to come up (%us) at timestamp %llu\n  refs=AGXArmFirmware::bootFirmware+0x1ec
```

`find c` decompiles every function on first use (17 s for a kext of 3,500
functions) and keeps the C with the project; later searches read that.
`-f 'function ~ X'` narrows what is decompiled.

> [!IMPORTANT]
> A `find c` pattern holding a byte offset (`+ 0x678)`) misses the C
> that prints it scaled by the pointer's type or as a member's name. `gd
> xref to '*($p + 0x678)'` finds the access either way.

## Collect the arguments a function is called with

```sh
gd find calls IOLog --args                            # arg0 (the first), arg1, … of each call
gd find calls trace --args -f 'arg0 = 0x2b'           # the calls passing 0x2b first
gd find calls trace --args --fields loc,arg0 --sort arg0   # an event table
gd find calls setObject:forKey: --args                # a message's, after its receiver
```

A constant is its value, a choice of two `5 or 0x12`, anything else the
expression as the C has it. The callers are decompiled for it, and `line`
is the call's line there.

## Record what you learn

```sh
gd sym rename fffffe0008e3f388 initFirmwareKext       # name an address
gd type apply AGXArmFirmware::bootFirmware 'int bootFirmware(AGXArmFirmware *this)'
gd lvar rename AGXArmFirmware::bootFirmware iVar2 err
gd lvar cmt AGXArmFirmware::bootFirmware err 'an IOReturn'
gd cmt set fffffe0008e852cc 'waits for the firmware' --kind dec
gd tag add AGXArmFirmware::bootFirmware decoded
gd fn ls -f 'NOT tags' --count                         # what is left
gd undo                                                # take back the last write
gd save
```

Writes stay in the bridge until `gd save` or `gd close`. `gd undo --list`
shows them, newest first; `gd undo -n 3` takes back three, `gd undo
--redo` brings them back. A `dec` comment shows in the C above its line.

[An export](#keep-your-work-across-rebuilds) writes all of it as gd
commands.

## Keep your work across rebuilds

`gd export` writes what you set in a program as gd commands, for git or
for a colleague, and `gd batch` replays them on a new import of the same
binary:

```sh
gd export --out notes/kext.gd                 # check it in beside your notes
gd open AGXG15C_1483.macho --fresh            # the same binary, analysed again
gd batch notes/kext.gd --keep-going           # there, or on another machine
```

What the import and its analysis made is left out, so a program you only
read has none ([what is in it](COMMANDS.md#gd-export)).

### Another build

When a new build of the binary comes, carry the names, types, comments and
tags over instead of setting them again:

```sh
gd open AGXG15C_1483.macho --name new
gd export --for new --out new.gd                  # each address moved to its match
gd -d new batch new.gd
```

The export's second line counts what it left out: what is on a function
with no match or a doubtful one, comments and variables inside a function
that changed, data and patches. `gd diff addr` helps to place those by
hand.

## Compare two builds

```sh
gd open AGXG15C_1471.macho --name old
gd diff prog --vs old -f changed                  # functions whose code differs
gd diff fn AGXArmFirmware::bootFirmware --vs old --normalize
gd diff fn AGXArmFirmware::bootFirmware --vs old --stat
gd diff data AGXArmFirmware::vtable 0x200 --vs old --as ptr
```

`diff prog` matches every function of the two, by symbols where both have
them and by the code and who calls it where they don't: stripped builds
too. `-f 'changed and not numbers'` leaves out those where only a number
changed, most often an assert's line. A row with a `confidence` under 0.5
is a guess; one `renamed` has another symbol there. `diff fn --normalize`
masks what a rebuild changes without changing logic (addresses in names
and constants, the decompiler's temporaries), so the diff shows the logic
that changed; `--depth 2` asks the same of the functions it calls, and
prints a row for each that differs. `diff data --as ptr` compares a table
slot by slot by what each pointer points to, so a moved table shows only
real changes.

`diff addr` says where addresses are in the other build, one a line on
stdin too: a function at its match, an instruction at the one it matches,
data by its symbol or by what the matched code refers to in its place
(`how` says which).

```sh
gd diff addr 0xfffffe0007a81234 AGXArmFirmware::vtable --vs old
```

`diff images` compares two kernelcache files, before anything is opened:

```sh
gd diff images --vs kernelcache_new -d kernelcache       # the kexts that changed
gd diff images AGXG15C --vs kernelcache_new -d kernelcache  # one's functions
```

## Patch a binary

```sh
gd patch bytes main+0x10 '20 00 80 52'
gd patch nop main+0x20 -n 2
gd patch asm main+0x10 'mov w0,#0x1; ret'
gd patch ls
gd patch rm main+0x10                        # revert one
gd patch export patched.bin                  # the original file, patches applied
```

`patch export` writes the file `gd open` imported with only the patched
bytes changed; what the loader changed at import (relocations, GOT slots)
stays as the file has it. `dis` and `dec` see a patch at once.

## Script Ghidra

When no command answers the question, Java can: `gd java` runs statements
on the program, with short helpers in scope, and prints the last
expression ([gd java](COMMANDS.md#gd-java)):

```sh
gd java 'func("main").getCallingConventionName()'
gd java 'functions().stream().filter(f -> f.hasVarArgs()).map(f -> row("name", qualified(f))).toList()'
gd java -F Dump.java -- ./out.json                 # a file; args holds the rest
```

A GhidraScript, yours or one of Ghidra's own, runs too:

```sh
gd script ls rtti                                  # Ghidra's own scripts, by name
gd script run ./Dump.java -- ./out.json            # compiled and cached
gd script run Dump.java --expect ./out.json:10     # fail unless it writes 10 lines
```

The script runs on the program `-d` names, in the bridge; what it prints
comes out as printed. [Scripts](USAGE.md#scripts) has the details.

## Common mistakes

| Typed | Instead |
|---|---|
| `gd search X` | `gd find str X`, `gd find c X` or `gd fn ls X` |
| `gd cg F` | `gd cg callers F` or `gd cg callees F` |
| `gd cmd 2>/dev/null` | `2>&1`, or `-q` (keeps the line saying a list was cut): the notes say what an answer can't see |
| `gd dis $((0x100003f48 + 8))` | `gd dis 0x100003f48+8`: `$((…))` prints decimal, and eight digits or more are read as hex |
| a loop over `gd mem read` | `gd mem read ADDR --as 'struct { u32 n; void *fn; }' -n N` (one row a record) |
| several `gd open FILE` at once | one after the other: each analysis takes gigabytes |

## Quick reference

The habits that matter most, to paste into your notes or a project's
`AGENTS.md`:

```markdown
## gd: Ghidra from the command line

- `gd --help`, `gd help COMMAND`, `gd help targets|filter|formats`.
- Keep stderr (`2>&1`): its `[gd]` notes qualify the answer, and an
  error's `tip:` lines say what to run.
- Read slices with gd, not the shell: `dec F --grep RE -C 2`,
  `--lines A:B`, `--at ADDR`; `dis F -n 20`; lists take `-f`, `--fields`,
  `--count`.
- `ls PATTERN` is text with `*`, or a regular expression when written as
  one (`fn ls 'init|start'`, `'^AGX'`), any case.
- Add to an address with gd (`ADDR+0x18`, `F-8`): eight bare digits or
  more are hex, and the shell's `$((…))` prints decimal.
- Writes undo with `gd undo`, and stay in memory until `gd save` or `gd
  close`; `gd export --out FILE` keeps the work as commands.
- One analysis at a time; `gd status` shows what runs, `gd close` stops
  this project's Ghidra.
```
