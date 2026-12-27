# Architecture

How gd works, and the decisions behind it. The passes that add to Ghidra's
analysis have [a page of their own](PASSES.md), and so has [what Ghidra does
that isn't documented](GHIDRA.md).

```text
gd (Rust, per call)                    Ghidra JVM (resident, one per project)
  clap → plan → client  ── UDS ──▶       bridge.Main: gd's Java bridge, a Ghidra module
  render                ◀─ ndjson ─      control: ping help status jobs cancel shutdown
                                         program lane: one worker, a queue of 256 jobs
```

- **One headless Ghidra per project** stays up between commands, so a
  command is one round trip over a Unix socket plus Ghidra's work.
- **The bridge is compiled against the installed Ghidra**, from sources
  the gd binary carries: no prebuilt jar to match a Ghidra version.
- **Ghidra runs without its launchers**: no `analyzeHeadless`, no
  GhidraScript base, no OSGi. gd starts `ghidra.Ghidra bridge.Main`
  itself.
- **Every request names its program.** The bridge's current program only
  answers a request that names none.

- [One call](#one-call)
- [The bridge](#the-bridge)
- [Wire protocol](#wire-protocol)
- [Query plan](#query-plan)
- [Objective-C sends](#objective-c-sends), [variadic
  calls](#variadic-calls-on-apples-arm64)
- [Which side does what](#which-side-does-what), [the functions'
  C](#the-functions-c)
- [Decisions](#decisions)
- [Source layout](#source-layout)

## One call

1. **Resolve the program**: `-d`, else the workspace default
   (`.gd.toml`), to a project and a program name in it
   (`app.rs`, `workspace.rs`).
2. **Find the project's bridge**: its endpoint file in
   `$XDG_STATE_HOME/gd/bridge/<sha16(project path)>/`, then a `ping`.
   A bridge is reused when its process is there, it answers, and its API
   level and source build are this gd's; otherwise it is restarted, its
   programs saved first.
3. **Start one if needed**, under a startup lock: compile the bridge if the
   cache lacks it, then exec what `analyzeHeadless` would run, minus bash
   (`src/bridge/launch.rs`). The bridge opens the project (creating it for
   an import), binds its socket, then writes the endpoint file.
4. **Send the request** and wait for its reply. A command over a second
   gets a status line on a terminal from `jobs` on a second connection;
   Ctrl-C sends `cancel`, SIGTERM leaves an import or an analysis alone
   (`watch.rs`).
5. **Print**: rows through the query plan and a renderer, an object, or
   text; the reply's `notes` go to stderr as `[gd] …` lines.

`batch` and `diff` hold one connection per bridge for the whole run.

## The bridge

- **Build.** `build.rs` embeds the sources under `bridge/`. gd compiles them
  with `javac` into `<state>/cache/<key>/bin/main` next to an empty
  `Module.manifest`, where key hashes the sources, the Ghidra version and
  the JDK's major version. `gd doctor` runs the compile.
- **Launch.** `java <LaunchSupport's -vmargs> -Xmx<heap>
  -Dghidra.external.modules=<module> -cp Utility.jar ghidra.Ghidra
  bridge.Main <endpoint dir> <project> [--create] --build <id>`. The heap and
  more options come from [variables](USAGE.md#environment-variables).
  Each start, Ghidra matches every class name in its jars against its
  extension points' names (1.1 s of 4.5 s). `ClassSearch.java` keeps the
  answer next to the compiled bridge and hands it back until a jar on the
  class path changes; one answer for each class path, as a plugin adds to it.
- **Two planes.** Control commands run on the connection's thread and see
  only `Status` snapshots, so they answer while the lane works. Program
  commands run one at a time on the lane worker and get a `Req` (the
  program, the arguments, a cancellable monitor); a full queue answers
  `busy`.
- **Jobs.** Each lane job has a monitor: `jobs` shows its step and
  progress, `cancel` stops it at its next check. The history keeps the
  last 100 notable jobs (cancelled, or a second or longer) apart from the
  last 10 quick ones. One in which memory ran out fails with that, or says
  its answer isn't all there is: Ghidra's analyzers only log it, from
  threads of their own (`Memory.java`).
- **Programs.** A program a request names is opened and stays open, under
  its own consumer, with its decompiler, its last 32 decompilations (kept
  while it is unchanged) and its undo history. Past four
  (`Programs.CAP`), the least recently used one is saved and closed; one
  that can't be saved stays open, and the reply's `notes` say so. The
  current program, for requests that name none, is the last imported, and
  stays open.
- **Writes** are Ghidra transactions named for what they change (`Set
  comment at 00101139`), so `undo` takes back one write at a time. They
  stay in the bridge until a save: `save`, `close`, or an analysis.
- **What goes is what gd looked at.** `open --fresh`, `rm`, `proj rm` and
  `prune` first ask what was set in a program, and send the state it was in
  along: `import` and `delete_program` refuse (`bad_state`) once it has
  another, as when a second gd has written to it. With `--force` there is
  no such question.
- **An import** runs as `NAME.importing`, and takes its name once it is
  analyzed and saved. One that fails, is cancelled or dies with the bridge
  leaves no program without its analysis that looks like one, and of
  `open --fresh` the old one as it was; the next import of NAME removes
  what a dead one left.
- **What a program is made of** is in a mark in its project (`used.rs`):
  the file, its part, its size and time. A new program has one from before
  its import, without the size and time: another workspace sees whose the
  project is, and after a reply that never came the next `open` compares
  hashes. So it does where there is no mark, or the file has another size
  or time.
- **Shutdown** takes no more jobs, gives the running one 15 s, then
  cancels it, saves every open program on the lane, and answers; then the
  bridge closes the project, releasing its lock, and exits. When a program
  can't be saved it answers why and goes on serving. `close --no-save`
  waits for nothing and saves nothing. SIGTERM (a logout, a reboot) does
  the same from a shutdown hook, which must run before Ghidra's closes the
  databases.
- **Locks.** The holder of a project's `<name>.lock~` is found with
  `fcntl(F_GETLK)`. A project another process holds is refused, naming its
  pid; gd never deletes a lock it doesn't own. It takes a lock left behind
  before it deletes the file: a Ghidra that opens the project just then is
  told it is locked, and doesn't lock a file that is gone. The startup lock
  is an `flock` on the endpoint directory's `starting`, which ends with its
  holder. `proj rm` and `prune` take it too: a Ghidra that starts holds no
  lock on the project for its first seconds. The file has the pid of the
  Ghidra its holder starts: when that gd is killed, the next waits for this
  one, and `close` ends it.
- **Signals.** A pid may be another process's by the time it is used. So gd
  opens a pidfd, checks that the process is a bridge (`bridge.Main` among
  its arguments, and for a pid from an endpoint file that project's
  endpoint directory), then waits for it and signals it through that alone.
  A bridge leads a process group with the decompilers it starts, which is
  signalled the same way (Linux 6.9).
- **A killed bridge** can't say what goes with it. So after each request it
  lists the writes no save has, which are Ghidra's undo history, in
  `unsaved.json` beside the endpoint. A bridge that ends in order deletes
  it; else the next gd names them.

### In Ghidra's GUI

`gd gui install` packs the compiled bridge into a Ghidra module
(`src/bridge/gui.rs`): `lib/gd.jar`, and `gd.properties` with the bridge's
build and gd's state dir. Its front-end plugin, `bridge.gui.GdPlugin`,
runs a `Bridge` on the project the GUI has open and publishes the endpoint
a client looks for, with `gui: true`. The client then talks to it as to
any other.

Within one JVM Ghidra shares an open program: `DomainFile.getDomainObject`
gives the bridge the object the CodeBrowser shows. So a write is on the
screen at once, both write into one undo history, and there is nothing to
keep in step. What a visitor in someone else's process does differently:

- **Programs.** gd takes a program the GUI shows for one request and gives
  it up after (`Open.take`, `giveBack`): closing it in the CodeBrowser
  closes it. gd never saves or evicts it. A program only gd has open stays
  open while it holds writes, which the GUI asks about as it closes the
  project, and closes after a minute unused when it holds none.
- **Threads.** The lane is an ordinary thread, as Ghidra's own background
  tasks are, and takes no lock the Swing thread waits for longer than one
  database call. Two things go elsewhere: undo runs on the Swing thread,
  where Ghidra's does, as the tools restore their state with it; the
  analysis of a program a tool shows runs in that tool's analysis thread
  (`AutoAnalysisManager.scheduleWorker`), so no two analyze at once.
- **Go on arm64.** The calling conventions gd corrects (`GoConventions`)
  are Ghidra's own objects, so the GUI's decompiler has them corrected too
  from gd's first command on such a program.
- **The end.** When the project closes, the endpoint goes at once, on the
  Swing thread; a daemon thread cancels the job and gives up the programs.
  Ghidra keeps the project's lock until then.

## Wire protocol

Newline-delimited JSON over a Unix socket, one request line, one reply
line:

```text
→ {"v":1,"id":7,"tok":"…","cmd":"functions","args":{"filter":"crc","limit":50},"prog":"kext"}
← {"v":1,"id":7,"ok":true,"data":{"count":12,"rows":[…],"total":12}}
← {"v":1,"id":7,"ok":false,"err":{"code":"not_found","msg":"no function named 'crc'","hints":["did you mean crc32?"]}}
```

- **Socket** `$XDG_RUNTIME_DIR/ghidra-<sha16>.sock`, else
  `<endpoint dir>/bridge.sock`. The endpoint dir is 0700; its `endpoint`
  file (0600) holds `{pid, api, build, bridge, socket, token, started}`,
  and `gui: true` from Ghidra's GUI.
- `tok` is required on every request; `prog` names the program; `from`
  names the client, and `jobs` shows it on the job, so a client finds its
  own among others running the same command.
- Lists are `{count, rows, total}`; a list cut by its `limit` says
  `truncated: true`, and a `count_only` request gets `total` alone.
- Error codes: `unknown_cmd bad_args no_program not_found cancelled busy
  io bad_state unauthorized internal`. `hints` are the error's `tip:`
  lines.
- An error of `java` also carries `at`, the lines of the code that are
  wrong (`[{line, msg}]`), and `output`, what it printed before; the client
  adds the lines' text.
- `notes`, on any reply, are what changes an answer's meaning: a guess, a
  cut, what the answer cannot see.
- API level 11 (`proto::API_V`, `bridge.Main.API_V`): an incompatible
  change bumps both. `help` returns the command table; the e2e test
  asserts it is the client's.

## Query plan

`src/plan/` decides what the bridge does and what the client does:

1. `--filter` is parsed and checked before any bridge work.
2. `ls PATTERN` and a `field ~ value` on the command's bridge field run in
   the bridge too (case-insensitive contains). The client applies the
   whole filter again.
3. The row cap (`--limit`, else the default) goes to the bridge only when
   the client can't change which rows there are or their order: no sort,
   no count, an exact filter or none.
4. A sort or a count fetches every row the bridge's filter keeps.
5. Then the client filters, sorts, selects fields, drops a row's
   `function` when its `loc` already names it (`drop_repeats`), and cuts.
6. A reply the bridge doesn't page (`xref`, `cg`, rows made here) goes
   through the same steps whole (`App::local_plan`).

## Objective-C sends

A message names a selector and leaves the class to the receiver, which is
known when the program runs. `Sends` finds them all and says of each what
the code says:

- **Where they are.** A selector is used by its stubs (`_objc_msgSend$save:`,
  in `__objc_stubs`), its cells in `__objc_selrefs` and its string: the
  functions that refer to one of those are the only ones looked at.
- **What they pass.** `Flow` follows such a function's p-code forward over
  every path, keeping for each register and stack slot a constant, `self`, a
  class object or an instance, and at a join what the paths agree on, or the
  few constants they bring: without stubs, compilers merge the ends of two
  messages into one call, which is then a send of both. So each call of a
  stub or of `objc_msgSend` has its selector and, often, its receiver:
  `self` in a method, a class reference, what `alloc`, `init` or
  `objc_opt_class` gives back, an instance variable by its declared class,
  `super` by the `objc_super` on the stack. Memory counts only where the
  program doesn't write it, or the loader and the runtime alone do
  (`Metadata.settled`): a variable that starts out as a class may hold
  another later. No decompiling: all of a program
  of 816 functions takes 0.2 s.
- **What they reach** (`Reach`): the receiver's class's method, else its
  superclass's; also the overrides of the classes deriving from it, unless
  the class is certain (`exact`: a class object, what `alloc` made). With no
  receiver, every method with the selector.

The classes come from the metadata, read straight from memory
(`Metadata`), not from Ghidra's symbols: those give a class's and an
instance's method the same name. In an image out of a dyld shared cache
the names of classes, selectors and types lie outside it, with every
image's, and a method list has offsets into them; there the symbols say the
names (`_OBJC_CLASS_$_Store`, `-[Store save:]`), and the messages come with
`sym copy`, which names the stubs between the images and the selectors and
then does the analysis' part again (`Outside`).

Ghidra has two analyzers for Objective-C. **Type metadata** names the
classes' methods and types them; gd keeps it. **Message** decompiles the
whole program to guess each receiver, and writes the guess as a call
reference to a method, with a label and a comment at the call. gd turns it
off (`Setup.before`): a guess can't be told from a fact afterwards, and gd's
own answer costs no import time. What it does besides, naming the stubs and
giving them their convention, `Prototypes` does from the metadata, with the
types the program's own methods have. `Setup` also makes functions of a
category's methods when the class is in another image, which Ghidra leaves
out. `Objects` makes each class a structure, so the C reads `self->_name`;
an init method goes on with what `[super init]` gave back, so that call gets
a signature of its own (Ghidra's override), which returns the class.

`Messages` writes the C's calls as messages, class objects by name and
constant strings as `@"text"`. An argument the sender passes on as it got it
leaves no trace in the code, so the decompiler leaves it out; the selector
says it is there, and `Flow` which it is. `Messages` changes what tokens
print, not which tokens there are or their lines, so all that is read from
the markup (`Markup`, line addresses) stays as it was.

## Variadic calls on Apple's arm64

What follows a variadic function's named parameters is on the stack there,
though registers are free. The decompiler looks for a call's arguments in
the convention's order; after two empty registers it takes the rest for
unused, so `printf("%d of %d\n", a, b)` had none. Ghidra's convention has
a rule for a variadic argument, which serves calls with a prototype of
their own alone. So `Variadics` gives each such function a convention that
has the registers of its named parameters and then the stack
(`__variadic1` for printf), made from Ghidra's own file: before the
analysis, as a decompiler reads a program's conventions once. A prototype
set later gets it too (`type apply F 'int f(int, …)'`), a few functions of
Apple's that Ghidra doesn't know have theirs (`NSLog`, `IOLog`), and so do
Foundation's variadic methods, whose types don't say it. One with a named
floating-point parameter keeps Ghidra's.

## Which side does what

Java has what needs the live program: its database, p-code, the
decompiler, transactions, names to resolve. It also cuts down what it
found before sending it: a search over 5 MB of C, or over a program's
memory, sends its hits. Everything that works on files, bytes or rows is
Rust: the command line, filters, sorting and formats, settings, processes
and locks, container formats, comparing two programs. Rust needs no JVM to
test and nothing to warm up.

So a feature that touches both is split where the data gets small: a
bridge command returns rows of facts, and the client picks, joins and
prints them.

## The functions' C

`CIndex` keeps, for each function decompiled for a command that reads
many, what `CCode` takes from the decompiler: the text and each line's
address, every memory access and call with its line, and the conditions
around them. `find c`, `find calls --args`, `class fields`, `fn mem`
and `xref to '*(g + 8)'` read it. It is packed: 4.3 MB for a
kext of 3,507 functions, whose C is 5.6 MB of text.

- **`Markup`** reads the C as tokens: statements, a call's arguments, the
  `if`s and loops around a line.
- **`Place`** says what a pointer is from its definitions: a root
  (`this`, a parameter, a global, a call's result, or a pointer loaded
  from another place) and a byte offset. Where paths join it goes on if
  they agree: a loop's variable is where it started plus a step (`$k`), a
  choice of two pointers is both. A loop is the merges a value comes back
  to itself through; what comes in there, an earlier loop may have moved.
- **`Span`** says which values an index may have by its making: a mask, a
  shift, a byte's extension, a loop's steps. Of one nothing is known of, it
  takes 0 and up.
- A global's accesses have the instructions Ghidra has references from:
  the decompiler puts a read where its value is used and one write in
  place of two or four, and merges what it can.
- **`Copies`** has the functions that copy and fill memory, with which
  argument is what: the C has no load or store for them.
- **`Dropped`** has the reads the decompiler removed because nothing uses
  the value, which on a device are the point: from the instructions'
  p-code, for the registers a function was called with or loaded.
- **`RefTree`** walks the calls for `fn mem --depth`, putting
  arguments in for parameters.
- **`MemoryRefs`** parses `*(*(g + 0x10) + 4)` to the same root and offset.
  For memory of a global itself it reads the functions that refer to any
  part of the object, or beside it: a compiler has a loop that goes down
  start at the end, which is the next one's address.

A search with a time limit has the likely functions decompiled first
(`Likely`): those that refer to a name or a string in the text, or whose
code has its numbers, by how much of it they may have, then by how few
others may, then the small ones. The rows are in the program's order all
the same.

A write drops the C it can show in, from the program's change records:
that of the functions containing a changed address, referring to it or
naming it, and of those resting on a changed type. A class's rename drops
everything, as does a decompiler option. An undo drops what the writes
since the first C touched; one that goes back further drops everything.

What is worked out of the whole program (its vtables, the calls through
them, Objective-C's sends) is kept for a state of it, `Revision`. Ghidra
counts every change; a comment, a tag, a variable, a type and a function's
new name (unless it is mangled) change none of that, so a command that
writes one says so (`Req.note`), and the state stays the same.

**It outlives the bridge.** `KeptC` puts it in the project's own directory
(`PROJECT.rep/gd/FILEID.c`), so it moves and goes with the project. The
file is of one save (Ghidra counts them) and one build of the bridge, and
of any other isn't read. It is written as the program closes with nothing
unsaved, and after decompiling, cancelled or not, when the last time is
more than 20 seconds ago.
The index listens from the moment the program opens, so what is written
before the C is first read, and saved, drops only what it touches. The
next bridge's first `find c` on that kext took 0.5 s where decompiling
took 17 s (December 2026); 87% of that is Ghidra's decompiler and what it
asks Java for, so gd can hardly shorten it, only do it once.

## Decisions

Made on purpose; change them only with a reason.

### Commands and output

- **One name per command**, with no aliases, and the same names, options
  and output as [rda](https://github.com/hitori-chan/rda), its sister tool
  for IDA Pro, where the task is the same. Another tool's word is none: gd
  runs the command it means only when that one reads, and a note gives its
  name.
- **What a command prints depends on the format only**: a table on a
  terminal, compact rows in a pipe; `dis`, `dec`, `cg dot` and `script
  run` print their text in both.
- **A list over the program shows 100 rows on a terminal** (`limit`),
  filtered or sorted too, with a note after them. In a pipe or a file it
  shows every row: a program reads it there, and a cut goes unseen (a
  script's `| grep` finds nothing in the first 100 functions of a kext,
  and `2>/dev/null` drops the note). Set, `limit` caps every list. A list
  of what was asked for (`dis`, `addr`, a class's slots, a function's
  variables, the memory blocks) shows all of it (`cli::uncapped`).
- **`ls PATTERN` is a regular expression when written as one**
  (`plan::is_regex`). Taken as plain text, such a pattern finds nothing,
  and `ls | grep -E` has to stand in for it.
- **Rows leave out what they'd repeat or leave empty**: null, false and
  default fields, and a `function` its `loc` names.
- **No job starts detached.** A command waits for its job; Ctrl-C cancels
  it. A job that outlives its reply's timeout keeps running in the bridge,
  and `gd status` shows it. So does an import or an analysis whose gd gets
  SIGTERM: agents run commands under `timeout`, and each run would start
  the import over. gd first waits until the import has `loaded` a copy that
  gd made (a slice, a kext), and deletes. Other jobs leave nothing in the
  project for the next command, and are cancelled.

### The workspace and settings

- **A program becomes the default only when the workspace has none.** A
  moved default sends commands without `-d` to a program opened for a
  look.
- **What is gd's has gd's name**: `~/.config/gd/config.toml`, a
  workspace's `.gd.toml`, `~/.local/state/gd`, `GD_*` variables, an
  export's `.gd`. Of Ghidra's own it reads what Ghidra does:
  `GHIDRA_INSTALL_DIR`, and the variables for its JVM.
- **What gd records stays out of a shared file**: where git tracks
  `.gd.toml`, `open` and `use` write `.gd.local.toml`, read on top of it.

### Files gd reads itself

- **gd takes a part out of a file itself** (`src/fat.rs`, `src/kc/`),
  into a scratch file Ghidra imports and gd deletes: the program holds the
  bytes. Ghidra's loader picks a fat file's slice by its language, which
  arm64 and arm64e share. Its file system for filesets reads the whole
  kernelcache, 110 MB and a million fixups, into the bridge's heap for
  one kext. gd's own reads what the kext needs, keeps the indirect symbol
  table that names its stubs, and answers for a name it lacks before any
  JVM starts.
- **A dyld shared cache is read where it lies** (`src/dsc/`). It is 7 GB in
  82 files: gd opens the ones that hold a part of the image, checks each
  against the UUID the cache has for it, and reads that part alone. The
  libraries share one `__LINKEDIT` of 1.7 GB, with a string table of 1 GB:
  the image gets one of its own, the names read one by one. Pointers are
  rebased by the chains of the image's pages; Ghidra's own file system
  (`DyldCacheFileSystem`) lists every pointer of the cache first, and a
  heap of 2 GB doesn't hold them. libobjc's `__OBJC_RO` and
  `__OBJC_RW` stay out: they are the builder's tables of all images'
  selectors and classes, not the library's.
- **A cache's stubs are named, not copied in.** What lies between the
  images (stubs, branch islands, shared slots) isn't the program's, so
  `sym copy` follows each one the program uses to its target and gives it
  that name, preferring one the image imports among those at an address.
  Ghidra's loader brings in whole mappings instead, hundreds of MB.

### Analysis

- **Go programs go through Ghidra's Go analysis**, which names the
  functions and makes the types, and gd puts right what it gets wrong
  (`bridge/golang/`), as steps of the same analysis so that all that
  follows builds on it. Parameters come from what the compiler wrote, never
  from a guess by the registers a function reads: where neither the stack
  check nor the trace record is complete, the function keeps what Ghidra
  has. Ghidra has that analysis for x86-64 and arm64 alone. For the other
  processors gd reads Go's table of functions itself (`GoFunctions`): where
  each starts, its name, where it goes on after a panic. Their parameters
  and the types are left out: there is no convention of Go's to put them
  in. On every processor the recovery takes that table for one that is
  sure, like x64 Windows'.
- **What a call is handed comes from the decompiler's p-code**
  (`CallValues`), not from a tracker of registers in gd, nor from
  Ghidra's `SymbolicPropogator`. The propagator holds one value for a
  register and stops where it has been, so past a choice it has one side's
  and doesn't say so; and a choice is how a client picks: a `csel` between
  two tables, an entry for one selector. In the decompiler's SSA form that
  choice is an operation (`MULTIEQUAL`) with an input per way in, whatever
  the instructions. gd finds the selectors that reach each block from the
  comparisons on its edges, to a fixed point, then the arguments as `k + m
  × selector`: no path is followed by itself, so a client with many
  branches costs no more than their number. It asks for the simplification
  style `normalize`: the style that makes C turns conditions around
  without saying so in the p-code it hands out, and its types split an
  address into a pointer and an offset.
- **`sym copy` gives names, not prototypes.** A mangled name's parameters
  don't say whether a method takes `this`, and a wrong one shifts every
  argument; the decompiler reads the call instead.
- **An Objective-C message counts as a call of every method it may
  reach**, marked `maybe` where the receiver leaves a choice, as a virtual
  call is: a caller left out is worse than one too many. What certainly
  goes elsewhere is left out, and counted in a note. Ghidra's analyzer of
  messages is off, because its guesses can't be told from calls.

### Two builds

- **gd matches two builds itself**, with no BinDiff to install and no
  export to write. The matcher is a crate it shares with rda
  ([rda-common](https://github.com/hitori-chan/rda/tree/main/crates/common)),
  so a fix there is one for both. The bridge reads each function once and
  sends hashes, not text: its instructions with addresses masked, what
  they refer to, the tables and vtables that hold it. The rest is Rust,
  tested on saved fingerprints with no Ghidra. A pair is taken on the sum
  of what speaks for it, as log odds, the surest first, and only when no
  other is nearly as good; what a text says against a pair counts too. A
  slot signed with one discriminator in both vtables of a class (arm64e)
  pairs its methods, whatever became of their code.
  How good that is: [Research](RESEARCH.md#matching-two-builds).
- **The answer for two builds is kept** in the state dir, under both
  programs' states and gd's own version: `diff prog`, `diff addr`,
  `export --for` and `diff fn --depth` ask the same question.

### Writes and scripts

- **Undo is Ghidra's.** Every write is one named transaction; gd keeps no
  journal of its own.
- **Scripts run without OSGi**: the bridge compiles a GhidraScript
  (`script_compile`), gd keeps its classes, and `script_run` runs them on
  the lane. `runScript()` can't work there.
- **`gd java` is javac in the bridge's JVM** (`javax.tools`): Ghidra's jars
  stay open between compiles, so a new line of code costs about a tenth of
  a second where a `javac` process takes seconds. The code is wrapped in a
  class whose lines are mapped back; javac itself says where its last
  expression is (the code is parsed with a `return` there), so gd has no
  Java grammar.
- **Compiled code stops when its job is cancelled.** Java can't stop a
  thread from outside, and code rarely looks at a monitor, so
  `CancelChecks` puts a check into its class files, at each method's start
  and each jump back. Only a single call into Ghidra or Java that ignores
  its monitor still has to end by itself.

### Ghidra's GUI

- **In Ghidra's GUI gd is a guest.** It never stops, kills or restarts
  that process, nor saves or closes what it shows: `close`, `proj rm`, and
  `rm` and `open --fresh` of a program on the screen are refused, `open
  --analyze` leaves the save to the user, and a plugin of another build is
  an error, not a bridge to replace. A GUI is told by its endpoint and the
  project's lock together, so neither a stale file nor a reused pid passes
  for one.
- **A transaction open in the GUI joins gd's**, as Ghidra has one per
  program: a write made during an analysis is undone with it. gd doesn't
  wait for one before a write (an analysis takes minutes); `undo` does,
  5 s, then names it.
- **gd's errors in the GUI go to its log and to the client**, not to a
  dialog. Ghidra's own `Msg.showError` may still show one: it runs later on
  the Swing thread, so the command doesn't wait for it.

## Source layout

```text
src/main.rs        parse → settings and workspace → bridge → run → print; lib.rs, all the rest
src/cli/           clap definitions: mod.rs the commands, program, read, query, write and
                   tools their arguments; help.rs GROUPS and EXAMPLES
src/words/         parsing argv: other tools' words (commands.rs) and flags (flags.rs), the
                   tips under an error
src/app.rs         App (settings, targets, formats), Session (one bridge connection)
src/workspace.rs   .gd.toml, .gd.local.toml: the project, aliases, the default
src/used.rs        what a program is made of and when a command last used it, in its project
src/fat.rs         a fat Mach-O's slices
src/macho.rs       a cache's image, by its name, and as a Mach-O of its own
src/kc/            a kernelcache: its images and their symbols; extract.rs, one of them
src/dsc/           a dyld shared cache: its files and images; extract.rs, one of them; slide.rs,
                   its pointers; names.rs, what an image uses of the others
src/config/        settings: GD_<KEY>, .gd.local.toml, .gd.toml, config.toml; keys.rs, those there are;
                   layer.rs, one file's; paths.rs
src/ghidra.rs      Ghidra and JDK discovery
src/client.rs      the bridge client: calls, timeouts by command, reconnects
src/watch.rs       the status line and Ctrl-C for a long call
src/notes.rs       stderr: the `[gd]` notes, errors and their tips
src/error.rs       errors with their tips, and the exit codes
src/transport.rs   endpoint file, connecting, a line out and a line back by a deadline
src/wait.rs        deadlines, and waiting for a file descriptor
src/proto.rs       requests, replies and their errors, API_V
src/plan/          what the bridge does and what the client does (rows.rs)
src/files.rs       a file written whole or not at all
src/pattern.rs     `find bytes`' hex and wildcards
src/sysreg.rs      `find sysreg`: ARM64's registers (sysregs.txt) as encodings
src/cases.rs       `dec --case`: a switch's case in the C, and its gotos' code
src/render/        formats: tables and objects, rows, code and memory, call graphs
src/setup.rs       `gd setup` (feature `setup`)
src/bridge/        the bridge's lifecycle
  mod.rs           probe, ensure, stop; a project path's folder and name
  launch.rs        spawn the JVM, wait for it, failure tips
  compile.rs       embedded sources, the compile cache, javac
  process.rs       a bridge's process, held by a pidfd: which it is, its end
  locks.rs         the startup lock, Ghidra's project locks, what a dead bridge leaves
  gui.rs           the plugin put into Ghidra's GUI; what is refused of a GUI's bridge
  state.rs         state dirs, scratch, endpoint paths, the bridge log
  unsaved.rs       what a killed bridge had not saved, named by the next gd
src/cmds/          command handlers, by help group; help.rs: `gd help` topics,
                   script_cache.rs: the classes of GhidraScripts
rda-common         a crate shared with rda, in rda's repository: the filter
                   language, the matching of two builds, what two
                   kernelcaches differ in, line diffs, what git tracks and
                   ignores, fat Mach-O files, a Mach-O's header
build.rs           embeds the sources under bridge/

bridge/            the Java bridge, package `bridge`: the process and its lane
  Main             init Ghidra, open or create the project, serve, drain
  Bridge           what serves a project: programs, lane, commands, server
  Server           socket, endpoint file, dispatch
  Lane             the program lane: jobs, monitors, cancel, history
  Registry         the command table, help
  Status           what control commands see (ControlCmds)
  Memory           whether it ran out, out of Ghidra's log
  Req              one lane request: program, arguments, monitor, resolvers, tx
  Programs         the open programs and their saves; Open, one of them: its decompiler,
                   assembler and C; Unsaved, the writes no save has, listed in a file
  ClassSearch      Ghidra's extension points, remembered between starts
  Err Json Page    errors, JSON, paging
bridge/gui/        the bridge as a guest in Ghidra's GUI
  GdPlugin         the front-end plugin: a project opens, a project closes
  Served           a Bridge on a project something else opened
bridge/cmd/        the commands, a `*Cmds` class per area
bridge/program/    what is in a program, and names for it
  Resolve Names    targets as written; names in replies
  Overloads        functions of one name, told apart by their parameters
  Suggest          close names for one that matched nothing
  Prog Bytes Elf   program, byte and ELF helpers
  Scan             the one search of a program's bytes: values and masks
  Constants        a constant's uses in code: operands, values and addresses built, switch
                   cases
  Registers        what registers hold along straight-line code, from its p-code
  Layout Fields    a type made for one read; bytes as its fields
  InputFile        the input file's bytes, and where they are loaded
  Rewritten        code a patch wrote over: read again, and what was known of it kept
  Patches          what was patched: the bytes, and the patches as they were made
  Encoding         which of an instruction's encodings the assembler takes, and an end to its
                   search; OpenBits, the bits of ARM's that Ghidra leaves open;
                   Operands, the places its names stand for
  Gaps             code no function holds, a run for each function it may be
  Unread           functions in bytes Ghidra never disassembled
  Handlers         exception handlers, which no function has
  GoFunctions      a Go program's functions, by its own table of them
  Revision         which state of a program what gd worked out of it is of
  Cells            uses of a symbol by way of the GOT
  Imports          what a program takes from other files, functions and data
  Outside          names for what a kext uses in other images; the pass that needs them
  Conventions      a calling convention of a program's own, made of its compiler's
  Variadics        conventions for variadic functions on Apple's arm64
  Calls            a call's own prototype, where its function's doesn't do
  Masked           an instruction's hashes, without what a link places
  Widths           how many bytes an instruction reads or writes
bridge/recover/    what Ghidra's analysis gets wrong or leaves out
  Recover          the passes, in order
  Relocations      an object file's, before the analysis: CoffObject, a Windows one's;
                   GotLoads, its reads of the GOT; Miswritten, those Ghidra writes wrongly
  Variant          at import: the ordinary processor, where the loader takes any variant
  Undefined        room for the variables an object file leaves undefined
  Splits Entries   functions cut in two; functions not found
  Words            functions that words in the data name, where nothing is relocated
  HiddenStrings    strings behind bytes that may be text
  GlobalEntries    64-bit PowerPC: functions with two entries, r2
  Leaves           functions, and parts of them, that a Windows program's table leaves out
  Addresses        addresses made in a register, with no reference
  Alone            functions nothing refers to, and no table names
  Outlined         code a compiler outlined; InPlace, a call fixup made of such code
  Devices          blocks for a device's registers and a raw image's RAM
  Unwind           functions the exception tables name, and the parts of them
  UnwindTable      those tables: where each function starts and ends; Pdata, a 64-bit
                   Windows program's
  Passes           what Ghidra doesn't do in an analysis, or after its first pass: its guesses
                   at functions that don't return and at calls that are jumps, a minute per
                   function for its switches; calling conventions, once at the end
  Fill             the `int3`s between a 32-bit Windows program's functions
  Tails            functions that are only jumped to, on ARM
  NoReturn         calls that don't return, by where the next function starts
  Returns          what someone says of one: `fn noret`, and `--off`
  Rerouted         where code goes after a patch: what is code of a function, and whether it
                   returns
  Followed         what Ghidra finds by following code, for code read when no analysis runs
  Needs            the registers code needs from what came before it
  Switches         code that goes on with another stack, and so returns after all
  JumpTables       arm64e's switches
  OpenTables       switches with no check of the index, or one Ghidra can't follow
  Cases            a switch's cases, for the listing and the decompiler, and which Ghidra
                   follows
  CasesAway        those of a switch nothing leads to any more, till something does
  Step             something of gd's in the midst of Ghidra's analysis
  Pointers         relocated words Ghidra has as bytes
  ComputedJumps    a function's jumps by register, read once for all rounds
  Jumps            tail calls out of the program, import stubs
  Linux            before the analysis: where Linux's tables say code goes on: warnings,
                   static keys, faults
  Warnings         after it: what a Linux warning's call takes, by its message
  Extents          where functions end by an ELF file's symbols, without unwind tables
  ElfFile          the file itself: sizes and addends Ghidra keeps none of
  Fixups           x86's call fixups that Ghidra lacks or has wrong: thunks, `__fentry__`
  Labels           before the analysis: names over the assembler's own labels and Linux's second
                   ones; the room before Linux's functions (`__pfx_f`), which is none
bridge/cxx/        C++ and its calls
  Vtables          classes and vtables, kept; VtableReader reads them from RTTI and symbols
  MsvcRtti         Microsoft's RTTI
  Places           which base a second vtable is for
  VtableLabels     `Foo::vftable` where an object's vtable pointer points, for the C
  Metaclasses      an IOKit image's classes from its OSMetaClass registrations
  ClassTypes       a class's structure: its size, a member per vtable slot
  Lineage          which vtables could be a base class's
  VirtualCalls     virtual call sites by slot, from p-code
  Ptrauth          arm64e discriminators: the method a virtual call names
  Calls            a function's calls, virtual ones too, and what a virtual call reaches
  Mangled          Itanium names: class, method; Substitutions, the name in another class
bridge/golang/     Go programs, as steps of Ghidra's analysis
  Golang           the steps: which run, and when
  GoTables         the reader of Go's tables, of a Go newer than Ghidra knows too
  GoStrings        strings and slices in the data, by the bytes there
  GoParams         a function's parameters, from its stack check and its trace record
  GoTags           structure fields' tags, as comments
  GoConventions    Go's calling conventions on arm64, put right
bridge/rust/       Rust programs
  RustStrings      the recovery pass: literals, by the lengths beside their uses
bridge/btf/        a Linux kernel's types
  Kernel           at import: prototypes by name, and the types they lead to
  Btf              the reader of BTF, a module's on top of its kernel's
  BtfTypes         its types as Ghidra's
  Silent           which `void f(void)` is one, and which is in assembly
bridge/xnu/        the tables XNU dispatches by
  Dispatch         the recovery pass: names, comments, types from what the tables say
  ExternalMethods  the tables user clients hand IOKit, and their entries
  SystemTables     a kernel's system calls, mach traps and MIG subsystems
  DispatchTypes    XNU's structures; a table's data typed with one
bridge/objc/       Objective-C
  Metadata         classes, categories, methods, instance variables, from memory
  PerProgram       what is kept of an open program, until it closes
  Methods          `-[Store save:]` both ways
  Flow             what the registers hold at each call, from p-code
  Sends            the sends of a selector or a function
  Reach            which methods a send may reach
  SendRows         sends as rows of `xref`, `find calls`, `cg`
  ClassRows        the classes in `class ls`, `slots`, `fields`
  Setup            at import: Ghidra's guesses off, the methods it leaves out
  Prototypes       the types of what sends messages, the stubs' names
  Objects          the classes as structures, and `self` as a pointer to one
  Messages         the C's calls as `[self save:x]`
  TypeCode         type encodings as C
bridge/code/       what the functions' code and C say
  Decompiler       Ghidra's, and a second one for what the first never ends with
  CIndex           the functions' C, kept until a change shows in it
  KeptC            that C on disk, in the project, for the next bridge
  CCode            one function's C: lines, memory accesses, calls
  Markup Place     the C as tokens; what a pointer points to
  Merge Span       what paths that join make of a value; an index's values
  Copies Dropped   accesses the C has no load or store for
  Unreached        the calls in blocks the C leaves out, and behind a static key
  Likely Deadline  which functions `find c` looks at first, and until when
  RefTree          `fn mem`: accesses, through the calls
  MemoryRefs       `xref to '*(g + 8)'`
  Members          the reads and writes of a structure's member
  Declared         variables' comments, beside their declarations
  CallValues       what a call is handed, for which values of a parameter; Ranges, a set of
                   them
  Fingerprints     each function's code with addresses masked, for `gd diff`
bridge/work/       the user's work, told from analysis's
  Annotations      what was set by hand, as gd commands (`gd export`)
  Baseline         the record of what analysis made, which the export leaves out
  ByHand           what people did to functions, kept through another analysis
  Kept             what people set in code, over Ghidra clearing it
  TypeC            types as C that says their sizes and offsets
  Tags             tags on functions and other addresses
bridge/script/     `gd java` and GhidraScripts (JavaCmds, ScriptCmds)
  JavaCompile      javac in this JVM, its class loader
  JavaSource       `gd java` code as a class: imports, methods, lines
  JavaScope        what that code has in scope: `p`, the helpers
  JavaTips         what a name it got wrong may have meant
  CancelChecks     makes compiled code stop at a cancel
```
