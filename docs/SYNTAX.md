# Syntax

What gd's commands share: how they take a target, a filter and a type, and
the formats they print. [Commands](COMMANDS.md) has each command's own options
and fields. `gd help targets|filter|formats` prints a short form of those
sections.

- [Global options](#global-options)
- [Targets](#targets)
- [Programs](#programs)
- [Types](#types)
- [List options](#list-options)
- [Filters](#filters)
- [Output formats](#output-formats)
- [Exit codes](#exit-codes)

## Global options

These work anywhere on the line:

| Option | Meaning |
|---|---|
| `-d DB`, `--db DB` | the program: an alias, a binary an alias names, a program of the project, or `PROJECT:NAME`; without it, the workspace's default |
| `-o FORMAT`, `--format FORMAT` | the [output format](#output-formats); `--json` is `-o json` |
| `--timeout SECS` | how long to wait for the reply, and the decompiler for one function ([Usage](USAGE.md#long-commands)): 24 days at most |
| `-q`, `--quiet` | no notes on stderr, except that a list was cut, which writes went with a bridge that died, and where `open --fresh` put what you had set |
| `-v`, `--verbose` | timings on stderr |

`gd --version` prints gd's version. In every command:

- **Required values are positional**: `gd xref to ADDR`, `gd sym rename ADDR
  NAME`.
- **`ls [PATTERN]`** keeps the rows whose name (a string's text, a comment's
  text) contains PATTERN, in any case; `*` in a name is any text, and one
  written as a regular expression is one ([Patterns](#patterns)).
- **`-n N`** is how many to produce (instructions, values, NOPs); **`--limit
  N`** caps the rows of any command that prints them ([List
  options](#list-options)).
- **OTHER**, the other side of a comparison, is another program, as `-d` takes
  it: an alias, a binary an alias names, a program of the project, or
  `PROJECT:NAME`.
- **A mistyped subcommand** gets the group's subcommands as a tip (`tip: gd
  mem has: map, read, data`), and a flag of another command's what to use
  instead. Another tool's word for a command that reads runs gd's, with a
  note (`gd decompile F` runs `gd dec F`); for one that writes, or could
  mean several, the error names gd's.

## Targets

Anywhere a command takes ADDR or FUNC:

| Form | Example |
|---|---|
| hex | `0x401000`, `00401000`, `401000` (bare: digits alone, or 8 or more hex digits, as gd prints addresses). One that is in the program's memory, printed so by gd, is always the address, whatever has that name; a note says so |
| an address space and offset | `ram:00401000`, `EXTERNAL:00000001`; of an overlay, `ov1::00401000`; of a section that isn't loaded, `.symtab::00000000` |
| a name as gd prints it | `main`, `AGXFirmware::bootFirmware`, `geo::Rect::vtable` |
| a mangled name | `__ZN11AGXFirmware12bootFirmwareEv` |
| a C name, in a Mach-O | `main` for `_main` |
| an Objective-C method, quoted for the shell | `'-[Store save:]'`, `'+[Store open]'`, `'-[Store(Sync) sync]'` |
| one of several functions of a name, by its parameters | `'OSObject::release(int)'`, `'OSObject::release()'` |
| Ghidra's and IDA's made-up names | `FUN_00401000`, `DAT_…`, `LAB_…`; `sub_401000`, `loc_…`, `off_…` |
| a string, by its text | `'"power-gate"'` (the double quotes are part of it) |
| any of these plus or minus an offset | `main+0x2c`, `Foo::vtable+0x10`, `main-8` (no `0x`: decimal) |

- Every `loc` gd prints is accepted back: `gd xref to
  AGXAcceleratorG15X::vtable+0x10` finds the constructors that store that
  address point.
- A name is exact. One that matches nothing fails, and the tip lists the
  names a few edits away (`did you mean check_serial?`) or the functions
  whose names hold it.
- An import's name stands for its stub, the PLT entry calls go through:
  `addr`, `dis`, `xref to`, `cg callers` and `find calls` work on it, and
  `dec` says it is an import.
- **One of several.** Where more than one has the name, a read takes the
  first and says which, and what else has it; a write changes nothing and
  lists them.
- **A string** is the one that is the text, else the only one that has it;
  several are listed, and none taken.
- **An address as other tools print it**: without its upper half
  (`0x7c4e0b0` for `fffffe0007c4e0b0`), or, for a file linked at 0, which
  Ghidra puts at 0x100000, as `objdump` has it (`0x1139` for `00101139`).
  When it isn't in memory and one address there fits, a read takes that
  one, with a note; a write refuses it, and names it in a tip.
- A vtable RTTI names (`geo::Rect::vtable`) is a target although no symbol
  has that name; `geo::Rect::vftable` is where its functions start.
- An Objective-C method is told by its brackets, so it needs no `--`
  before it, options may follow it, and a category may be left out.

`find calls`, `xref to` and `cg callers` also take:

| Form | Means |
|---|---|
| `Foo::vtable+0x20` | the calls through that vtable slot (here slot 0x10) |
| `Base::method` | a method no function has (pure virtual, or declared in a class without a vtable): the calls of its overrides |
| `save:`, `sel_save:` | an Objective-C selector: the messages with it |
| `'-[NSString length]'` | a method of another image: the messages that may reach it |

`xref to` alone also takes memory, for its reads and writes:

| Form | Means |
|---|---|
| `AGXAccelerator.fw` | a structure's member, in every function |
| `'*(g + 0x10)'`, `'*(*(g + 0x10) + 4)'` | what a global points to, written as `dec` prints it |
| `'g_recs[3]'`, `'g_recs[$k]'` | an element of an array, or any element |
| `'*($p + 0x280)'` | that offset from any pointer |

## Programs

`-d DB` names the program a command works on, and `--vs` (`mem read --in`,
`xref to --in`) the other side of a comparison, in the same forms:

| Form | Means |
|---|---|
| `kext` | an alias in the workspace's `.gd.toml` |
| `kexts/AGXG15C_1483.macho` | a binary an alias names |
| `crackme` | a program of the workspace's project |
| `old:v1` | the program `v1` of the project `old` |
| `old:` | the project `old`'s first program |
| `/srv/re/old:v1` | a project by its path |

Without `-d`, a command works on the workspace's default (`[db]
default`). [Usage](USAGE.md#the-workspace) explains the workspace.

## Types

Type arguments are C: `int`, `char *`, `uint[8]`, `struct foo *`,
`AGXFirmware *`. `struct`, `union` and `enum` tags and `const` and
`volatile` are accepted and dropped (`const struct foo *` is `foo *`).
`type create` and `type apply` take declarations and prototypes:
`'struct S { int n; char *p; };'`, `'int f(char *s)'`.

## List options

Every command that prints rows takes these:

| Option | Meaning | Default |
|---|---|---|
| `-f`, `--filter EXPR` | keep the rows matching EXPR ([Filters](#filters)); `-f` again ANDs | |
| `--fields a,b` | these fields, in this order; `--fields -a,b` drops them | all |
| `--sort a,-b` | sort by `a`, then by `b` descending | the command's order |
| `--limit N` | at most N rows; `0` = all | 100 on a terminal (the `limit` setting), all in a pipe |
| `--count` | print how many rows there are | |

A list over the program shows:

| Printed to | Rows |
|---|---|
| a terminal | the first 100, filtered or sorted too, then a line saying so: `[gd] 100 rows: --limit 0 for all`, or `100 of 2713 rows` where gd knows how many there are |
| a pipe or a file | all of them: a program reads them there (`grep`, `wc`), and would miss a cut |

Set, `limit` caps both (`gd cfg set limit 200`). A list of what you asked
for shows all of it anywhere: a function's instructions (`dis`), the
addresses given (`addr`), a class's slots, a function's variables, the
memory blocks. Their `--help` says `[default: all]`.

A sort orders every row before the cut, and a count counts every row.

A command that prints one object (`info`, `fn get`, `class get`) takes
`--fields` alone of these.

### Patterns

`ls [PATTERN]` keeps the rows whose name (a string's text, a comment's
text) contains PATTERN, in any case. It combines with `-f`.

- In a name, `*` is any text: `fn ls 'AGX*Queue'`. In a string or a
  comment, `*` is itself.
- A PATTERN written as a regular expression is one, in any case: it has
  `|`, a leading `^`, a trailing `$`, `(?`, `.*`, `.+`, `\`, `?`, `+` or a
  `[…]` class, and it compiles (`fn ls '^AGX(Fw|Fender)'`, `str ls
  'timeout|retry'`). A C++ operator, an Objective-C method (`-[Cls sel:]`)
  and a `$` inside a name stay text.
- An empty alternative (`a|`) would match every row: an error.

## Filters

`-f 'field OP value'`, combined with `AND` (`&&`), `OR` (`||`), `NOT`
(`!`) and parentheses. The words may be in any case.

| Operator | Meaning |
|---|---|
| `=`, `!=` | exact, case-sensitive; on a list, any element / none |
| `>`, `>=`, `<`, `<=` | numbers, and addresses: `address >= 0x401000` |
| `~`, `^`, `$` | contains, starts with, ends with, any case |
| `!~` | does not contain |
| `=~` | a regular expression, any case; quotes optional (it ends at an unmatched `)`, or at a spaced `AND` or `OR`) |
| `IN [a, b]`, `IN (a, b)` | equal to one of these; on a list, any element |
| `EXISTS`, `EMPTY`, `NULL` | presence; a field alone means `EXISTS` (`-f export`) |

```sh
gd fn ls -f 'size > 4000' --sort -size --fields name,size --limit 10
gd str ls -f "value =~ '^https?://'" --count
gd sym ls -f import --fields name
gd fn ls -f 'NOT tags'
gd class slots Foo -f 'slot = 0x190'
```

A `0x…` literal compares as a number (`slot = 0x1A0` matches `0x1a0`);
quoted, it is text and must match exactly. Sorting on a field some rows
lack puts those rows last.

A filter that keeps nothing because no row has a field it names says so,
with the fields there are:

```console
$ gd fn ls -f 'nmae ~ main'
[gd] -f: no row has nmae (fields here: name, address, size, signature; rows leave out false and empty ones)
no results
```

## Output formats

| Where | Default |
|---|---|
| a terminal | rows as an aligned table; one object as `key  value` lines; `addr` as a block per address; `mem read` as a hexdump |
| a pipe | `compact`: a row a line, its address, name, (size) and value bare, the rest `key=value`; `no results` when there are none |
| `dis`, `dec`, `cg dot`, `script run` | assembly, C, DOT and what the script printed, in both |
| `java` | what the code printed, then its answer: rows, an object or text |

`-o FORMAT` (or `--json`) picks one command's format, and the `format`
setting every command's: `gd cfg set format jsonl` for scripts that parse
JSON.

| Format | Prints |
|---|---|
| `table` | aligned columns; long text clipped to the terminal |
| `compact` | a row a line, as piped; a text that would read as another field (`f  size=9`) is in quotes, as in JSON |
| `json` | one JSON document (`--json`) |
| `jsonl` | one JSON object per line |
| `csv`, `tsv` | with a header row; a text with the separator, a quote or a line break is in quotes (RFC 4180), so a row can take several lines: use `jsonl` for what reads by lines |
| `ids` | the first column (address or name) only; a list in it, an item per line |
| `tree` | `cg` rows nested under their caller or callee |
| `c`, `asm` | `dec` and `dis` text |

A write prints one line in a format for people (`renamed FUN_00401000 to
parse at 00401000`) and its object in a data format.

What the rows hold:

- **Numbers.** Addresses `00105d10` (hex as Ghidra prints them, no
  prefix), offsets and values `0x…`, sizes and counts decimal. `dec`
  prints constants in hex (`this + 0x2710`, where Ghidra prints `this +
  10000`), 0 to 9 as digits.
- **Lean rows.** A field that would be null, empty, false or its default
  is left out: no `tags` means untagged, no `signature` means Ghidra's
  default one.
- **Names** are qualified (`AGXFoo::vtable`); the mangled one, when the
  loader kept it, is the `mangled` field.
- **File metadata stays out.** `str ls`, `cmt ls` and `xref to` leave out
  section names, `.dynstr`, the loader's comments on ELF headers and
  tables, and references from unwind tables and headers; `--all` brings
  them back. `fn ls` leaves out Ghidra's stand-ins for imports in its
  EXTERNAL block and marks the PLT stubs `import`. `type ls` shows the
  program's own types (`--all`: also built-ins, arrays, pointers, the
  loader's and the unwind tables').

> [!IMPORTANT]
> stderr carries only notes that change what an answer means: a list cut
> at its limit, a guess, what an answer cannot see (virtual calls make no
> reference; an entry point outside memory). Don't discard it. `-q` drops
> the notes, but not the line saying a list was cut, nor the one that says
> where `open --fresh` put what you had set.

Errors are `error: MSG`, then a `tip:` line for each way on, as clap
prints its own:

```console
$ gd fn get comput
error: no function named 'comput'
  tip: did you mean compute?
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success, empty results included |
| 1 | an error, or another check of `gd doctor` that failed |
| 2 | a usage error |
| 3 | the bridge is unavailable or busy, or its project has no program |
| 4 | no Ghidra or JDK that gd can use (`gd doctor` too) |
| 130 | stopped with Ctrl-C, SIGTERM or SIGHUP |
