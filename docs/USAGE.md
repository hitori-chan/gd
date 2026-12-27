# Usage

How gd keeps programs and Ghidra processes, what it does when something
goes wrong, and its settings. [Syntax](SYNTAX.md) covers targets, filters and
output; [Commands](COMMANDS.md) every command.

- [How it fits together](#how-it-fits-together)
- [Programs](#programs)
- [The workspace](#the-workspace)
- [Bridges](#bridges), and [Ghidra's GUI](#ghidras-gui)
- [Long commands](#long-commands): [timeouts](#timeouts)
- [Scripts](#scripts)
- [When something fails](#when-something-fails)
- [Configuration](#configuration): [settings](#settings), [where they come
  from](#where-settings-come-from), [Ghidra and the
  JDK](#ghidra-and-the-jdk), [environment
  variables](#environment-variables), [files](#files)

## How it fits together

`gd open` analyses a binary once. It keeps the program in a Ghidra
**project**, and records an **alias** for it in the **workspace**, the
directory with your `.gd.toml`. From then on a command takes the
alias to the program, and asks the **bridge** that has the project open: a
headless Ghidra. When there is none, gd starts one.

```mermaid
flowchart LR
    C["gd -d kext dec F"] --> A
    subgraph W [your workspace]
        A["the alias kext,<br>in .gd.toml"] --> B["the binary"]
    end
    subgraph S [~/gd-projects]
        D[("the Ghidra project,<br>a program in it per alias")]
    end
    A -->|by the alias| D
    D <-->|loaded, saved| P["the bridge<br>that answers"]
```

## Programs

`gd open FILE` imports a binary into the workspace's Ghidra project and
records it in the workspace under an alias.

- The project is a plain Ghidra project, `<projects_dir>/<name>.gpr`,
  named after the workspace's directory the first time: `src`, or `src-2`
  when `src` holds programs of another directory's files. The program's
  name in it is the alias.
- The import runs Ghidra's auto-analysis, then gd's [recovery
  passes](PASSES.md): functions Ghidra splits, misses or makes of data, and
  jump tables it can't read. A 1.2 MB kext takes 84 s (October 2026).
  `--no-analyze` imports only; `--no-recover` skips the passes.
- `gd open ALIAS --analyze` runs the analysis and the passes again, and keeps
  what you set: names, types and comments, and functions you made, gave an end
  or removed. `gd open FILE --fresh` imports the file again: what you set in
  the old program goes into a file first, and a note has the `gd batch` that
  sets it again.

```console
$ gd open kexts/AGXG15C_1483.macho --name kext
[gd] starting the bridge for agx…
[gd] kext = kexts/AGXG15C_1483.macho in .gd.toml
imported kext: AARCH64:LE:64:AppleSilicon, 2713 functions; recovery: 14 functions added, 129 joined, 13 removed, 19 jump tables
```

## The workspace

`.gd.toml`, in the working directory or a parent, names the project
and maps aliases to binaries:

```toml
project = "agx"

limit = 200                  # settings go above [db]

[db]
default = "kext"             # the program a command takes without -d
kext = "kexts/AGXG15C_1483.macho"
old = "kexts/AGXG15C_1471.macho"
tool_arm64 = { file = "tool", arch = "arm64" }    # gd open tool --arch arm64
AGXG15C = { kernelcache = "kc", kext = "com.apple.AGXG15C" }    # gd open kc --kext AGXG15C
libobjc_A = { dyld_cache = "dsc", image = "/usr/lib/libobjc.A.dylib" }    # gd open dsc --image libobjc.A
```

`gd open` writes it: the project, the alias (the file's name, or
`--name`), and the default when the workspace has none. Opening another
program leaves the default alone, so commands without `-d` never move to
a program you opened for a look. Paths are relative to the file.

An alias is the program's name in the project: any that Ghidra takes (no
`:`, no part starting with `.`; a `/` makes a folder). A workspace in `~` or
`/` gets no project of its own: `gd cfg set project NAME --local` names one.

| Command | Does |
|---|---|
| `gd -d DB CMD` | runs one command on DB: an alias, a binary an alias names, a program of the project, or `PROJECT:NAME` |
| `gd open ALIAS` | opens a program again by its alias (`--analyze`, `--fresh` with it) |
| `gd use DB` | makes DB the default; `gd use` prints it |
| `gd ls` | the workspace's programs (`default`, `open`, `missing`), then the project's others; `--all` every project's |
| `gd rm DB…` | deletes programs from their projects, and their aliases |
| `gd proj ls`, `gd proj rm P` | the projects in `projects_dir`; delete one (its bridge stopped first) |
| `gd prune --gone`, `gd prune --unused 60` | deletes the programs whose file is gone, or that no command used for 60 days, but for those that hold work: it lists them, and asks |

- With several programs in the workspace, an empty answer or a name not
  found says which program answered.
- `-d PROJECT:NAME` works from any directory; aliases only under the
  workspace's.
- **`.gd.local.toml`** beside `.gd.toml` takes the same keys and wins.
  When git tracks `.gd.toml`, or the local file exists, `open`, `use`,
  `rm` and `prune` write there, and the shared file stays as it is. Add it
  to `.gitignore`.
- Both take settings ([Configuration](#configuration)). When gd records a
  value it changes that value only: comments and order stay.

## Bridges

A command finds the bridge serving its project, or starts one: a headless
Ghidra JVM running gd's Java bridge, about 5 s to start with a 1.2 MB
program. It stays up for the next command, which then takes about 8 ms plus
Ghidra's work.

| Command | Does |
|---|---|
| `gd save` | saves the program |
| `gd close [--no-save]` | saves every open program of the project (or not) and stops its bridge |
| `gd status` | the running bridges, and what a busy one does ([its fields](COMMANDS.md#gd-save-gd-close-gd-status)) |

- One bridge per project serves all its programs. The last four used stay
  open; past that the oldest is saved and closed.
- Writes stay in the bridge until a save: `gd save`, `gd close`, or an
  analysis. Ending the bridge with SIGTERM (a logout, a reboot) saves too.
  `gd undo` takes writes back one at a time, as far as the last save.
- Several gd processes can use one bridge at once. Ghidra runs one
  program job at a time: a command behind another waits, and a terminal
  shows what it waits for.
- A bridge built from other gd sources, or speaking another protocol, is
  restarted by the next command, its programs saved first.
- The bridge holds the project's lock. A project another Ghidra holds is
  refused, naming the pid; gd never deletes a lock it doesn't own.

## Ghidra's GUI

Ghidra's GUI opens the same projects, one process at a time: `gd close`
before you open one there that gd has a bridge on. With [gd's
plugin](INSTALL.md#ghidras-gui) in it, gd then works on the project open
in the GUI, through the GUI:

- What gd writes shows in the GUI at once, and the other way round. There
  is one undo history: `gd undo` reverts the last change, whoever made it,
  an analysis too.
- gd reaches every program of that project, on the screen or not; a
  request that names none gets the one on the screen. Another project gets
  a bridge as usual.
- A program only gd opened stays open for a minute after the last command,
  or as long as it has unsaved writes. Ghidra can't rename or delete it
  meanwhile.
- Nothing is saved until `gd save` or a save in the GUI, not by `gd open
  --analyze` either while the GUI shows the program. A save ends the undo
  history, as Ghidra's does. The GUI asks about unsaved programs as it
  closes the project, those only gd opened too.
- `gd close` and `gd proj rm` are refused: close the project in the GUI.
  So are `gd rm` and `gd open --fresh` of a program the GUI shows.
- The GUI stays usable while a command runs. A script that asks for
  something (`askAddress`) asks in Ghidra's window.

```console
$ gd status
project=agx  pid=41213  gui=true  program=kext  up=2m10s  ghidra=12.2
$ gd close
error: agx is open in Ghidra's GUI (pid 41213), which gd does not stop
  tip: `gd save` saves a program; close the project there to end it
```

Without the plugin a command on a project the GUI holds fails at once:

```console
$ gd fn ls
error: project ~/gd-projects/agx is locked by pid 41213
  tip: `gd gui install`, then restart Ghidra: gd works on the project open there
  tip: or close the project there
```

## Long commands

- A command that takes over a second (an import, an analysis, a search, a
  big decompile, or any command waiting behind another client's job)
  shows one status line on a terminal: the job's step, its progress and
  the time so far, or the job it waits behind.
- Ctrl-C (or SIGHUP) cancels the job in the bridge, where it would
  otherwise keep running; gd exits 130. Another one, once the cancel is
  sent, exits without waiting for the job to stop. A cancelled import says
  what it left.
- SIGTERM, which `timeout 60 gd open BIG` sends, ends gd but not an import
  or an analysis: that goes on in the bridge, and is saved there. Of a file's
  slice, kext or image gd ends once the bridge has read it. The next
  `gd open BIG` waits for the job, for as long as it is given, and opens the
  program; with `--analyze` or `--fresh` the job would start again. `gd status` shows how far it is; `gd close` stops it. Any other
  job SIGTERM cancels, as Ctrl-C does; what `find c` has decompiled by then
  is kept.

### Timeouts

| Limit | On | Changed with |
|---|---|---|
| none | an import, an analysis, decompiling, a search | `--timeout SECS`, or the `timeout.call` setting |
| 300 s | the reply to any other command | the same (`0`: no limit) |
| none | the decompiler, for one function | `--timeout SECS`, or `timeout.decompile` |

- A reply that doesn't come in time fails; the job may still run in the
  bridge, and `gd status` shows it.
- `find c` stops at that time instead, prints the lines it found and
  exits 1, with how many functions it didn't get to: it looks first at
  those likely to have the text, and the next one goes on from there.

## Scripts

`gd script run Foo.java [-- ARGS]` compiles a GhidraScript in the bridge
(once: its classes are cached by content) and runs it on the program. A
compiled `Foo.class` works too. A bare name (`gd script run Foo`) is
looked up in `scripts_dir`, then among the scripts Ghidra ships; `gd
script ls [PATTERN]` lists both, with each one's description.

- Scripts are in the default package: `public class Foo extends
  GhidraScript`.
- What the script prints comes out as printed, in a pipe too.
- The script runs in the bridge's working directory, so arguments that are
  paths (`./x`, `../x`, an existing file) are made absolute, as are
  `--expect PATH[:MIN_ROWS]` files (the command fails unless the script
  writes them).
- What a script changed before it failed or was stopped stays: `gd undo`
  takes it back.
- Ctrl-C stops a script in any loop of its own, whether it looks at its
  `monitor` or not (a `Foo.class` you compiled: only if it does).
- A script that calls `runScript()` can't run: gd runs one script at a
  time, without Ghidra's OSGi script host.

## When something fails

| What happened | What gd does | What you do |
|---|---|---|
| The bridge died (killed, out of memory) | the next command starts another on the last save, and names the writes that save lacks | make those writes again |
| A command got no reply in time | `error: no reply in Ns: the job may still be running in the bridge` | wait, `gd status`, or `--timeout 0` |
| The project is locked | the error names the pid holding it | close it there, or `gd gui install` for [Ghidra's GUI](#ghidras-gui); an orphaned gd bridge: `gd close` ends it, its programs saved |
| The plugin in Ghidra's GUI is another gd's | the error says so; gd never restarts the GUI | `gd gui install`, then restart Ghidra |
| Ghidra or the JDK is missing | exit 4, the tip names the setting | `gd doctor`, then `gd cfg set install_dir DIR` |
| The bridge fails to compile or start | the error quotes `bridge.log` | `gd doctor`; the log is in the bridge's state dir |

`gd doctor` checks Ghidra, the JDK, the bridge build, the running bridges
and stale project locks; `--clear-stale` removes locks and endpoint files
nothing holds.

## Configuration

Nothing needs configuring. Ghidra is found, the JDK is the one Ghidra's
launcher picks, and `gd open` makes a project for the directory it runs in.
`gd cfg` prints every setting, its value and where the value comes from.

### Settings

| Key | Default | Meaning |
|---|---|---|
| `install_dir` | found | the Ghidra install |
| `projects_dir` | `~/gd-projects` | where Ghidra projects go |
| `project` | the workspace's | a project's name in `projects_dir`, or its path (a `.gpr` works) |
| `scripts_dir` | `~/ghidra_scripts` | user scripts: `script ls`, bare names in `script run` |
| `format` | `auto` | output format; `auto` is a table on a terminal, compact rows in a pipe |
| `limit` | `100` | rows a list prints without `--limit` (`0`: all); unset, a list in a pipe prints all |
| `timeout.launch` | `240` | seconds a bridge may take to start (`0`: no limit) |
| `timeout.call` | `300` | seconds to wait for a reply (`0`: no limit); long commands (import, analysis, decompiling, searches) wait as long as they take unless it is set |
| `timeout.shutdown` | `60` | seconds `close` waits for the bridge to exit, its programs saved, before it kills it (`0`: no limit) |
| `timeout.connect` | `60` | seconds to retry connecting while a bridge starts |
| `timeout.decompile` | `0` | seconds Ghidra's decompiler may spend on one function (`0`: no limit) |

`--timeout SECS` sets both the reply wait and the decompiler's time for
one command.

Ghidra refuses a project path with a part starting with `.`, so
`projects_dir` must not be under one, as `~/.cache` is.

### Where settings come from

The first of these that sets a key wins:

1. the command line (`-o`, `--limit`, `--timeout`, `-d`)
2. the environment: `GD_` and the key in capitals, `.` as `_`
   (`GD_TIMEOUT_CALL`)
3. the workspace, in the working directory or a parent:
   `.gd.local.toml`, then `.gd.toml`
4. the global file: `$XDG_CONFIG_HOME/gd/config.toml`
   (`~/.config/gd/config.toml`)
5. what gd finds, then the defaults

A path may start with `~` and is relative to the file that holds it. All
files take the same keys, but `install_dir` and `scripts_dir` in a
workspace's are an error: they name what gd runs, and a workspace may come
with an archive somebody else packed.

```sh
gd cfg                              # every setting, its value and its source
gd cfg get install_dir
gd cfg set install_dir ~/ghidra_12.2_PUBLIC
gd cfg set limit 200 --local        # in the workspace's .gd.toml
gd cfg unset limit --local
```

Writes keep the file's comments and order. An unknown setting is an error, and
so is a value that isn't of its kind: every command refuses the file until
`gd cfg unset KEY` takes it out. Several gd at once change a file one
after the other, and it is written whole or not at all.

### Ghidra and the JDK

`gd doctor` shows what gd found and checks that the bridge compiles.

- **Ghidra**: `install_dir`, else a `ghidra` launcher on `PATH`
  (symlinks followed), the install Ghidra last ran from
  (`~/.config/ghidra/lastrun`), `/opt/ghidra`, `/usr/share/ghidra`,
  `/usr/local/ghidra`, then the newest `ghidra*` directory in `/opt`, `~`
  and `~/.local/share/ghidra`. A configured directory that is not a Ghidra
  install, or holds one older than 12.2, is an error; an older one found
  elsewhere is passed over.
- **JDK**: the one Ghidra's launcher picks (`support/LaunchSupport.jar`):
  `JAVA_HOME_OVERRIDE` in `<install>/support/launch.properties`, else the
  JDK Ghidra saved, else its search. Change it the way Ghidra's docs say.
  When the launcher can't run: `JAVA_HOME`, `java` on `PATH`, Ghidra's
  saved JDKs, the newest in `/usr/lib/jvm`.

### Environment variables

| Variable | Effect |
|---|---|
| `GD_<KEY>` | a [setting](#settings) |
| `GHIDRA_INSTALL_DIR` | `install_dir`, where `GD_INSTALL_DIR` isn't set: Ghidra's own tools read it too |
| `GHIDRA_HEADLESS_MAXMEM`, `GHIDRA_MAXMEM` | the bridge's memory, as `-Xmx` takes it |
| `GHIDRA_JAVA_OPTIONS`, `GHIDRA_HEADLESS_JAVA_OPTIONS` | more options for its JVM |
| `JAVA_HOME` | the JDK, when Ghidra's launcher can't run |
| `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR` | gd's directories; used only when absolute |
| `XDG_DATA_HOME` | where `gd setup` puts Ghidra and gd looks for one (`~/.local/share`) |
| `NO_COLOR`, `TERM=dumb`, `CLICOLOR_FORCE` | colors in help and errors: the first two turn them off, the last on |
| `COLUMNS` | the table width, on a terminal that reports none |

`GHIDRA_HEADLESS_MAXMEM` goes before `GHIDRA_MAXMEM`. With neither, the
bridge gets a quarter of the memory of the machine or the container, 2 GB at
least and 8 at most.

### Files

Under `$XDG_STATE_HOME/gd/` (`~/.local/state/gd/`), owner-only:

| Path | Holds |
|---|---|
| `bridge/<hash>/` | one project's bridge: its endpoint file (socket, token, pid), `bridge.log` (this start's; `bridge.log.1` is the one before), the socket when there is no `$XDG_RUNTIME_DIR`, and, while there are any, `unsaved.json`: the writes no save has |
| `cache/<key>/` | the compiled bridge, one per gd source, Ghidra version and JDK |
| `scripts/<key>/` | compiled user scripts |
| `match/` | the matches of two builds, one file per pair (`gd diff prog`) |
| `replaced/` | what was set in a program `gd open --fresh` replaced: `gd batch FILE` sets it again. gd deletes one only after an import that failed, with all of it still in the program |
| `deleted.jsonl` | what `gd rm`, `gd proj rm` and `gd prune` deleted, and the file each was made from |

The projects themselves are Ghidra's: `<projects_dir>/<name>.gpr` and
`<name>.rep`, where `gd/` has what gd keeps of each program: the C it
decompiled, and `used/`, what it was made of (the file, the part of it, its
size and time then) and when a command last used it. Ghidra's
GUI opens them too, when no bridge holds them ([above](#ghidras-gui)).
