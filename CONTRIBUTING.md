# Contributing

How to build, test and change gd. [Architecture](docs/ARCHITECTURE.md)
says how it works and [what each file
does](docs/ARCHITECTURE.md#source-layout): read its
[Decisions](docs/ARCHITECTURE.md#decisions) and the [Ghidra
notes](docs/GHIDRA.md) before changing behaviour. The [Plan](docs/PLAN.md)
says what comes next, and what was declined.

- [Set up](#set-up)
- [Test](#test)
- [Rules](#rules)
- [Conventions](#conventions)
- [Commits and versions](#commits-and-versions)

## Set up

You need all that [Install](docs/INSTALL.md) lists, and
[uv](https://docs.astral.sh/uv/) for ruff. The tests run on the Ghidra gd
finds (`GHIDRA_INSTALL_DIR` picks another).

```sh
cargo build
cargo run -- doctor
```

Try a change away from your own projects and bridges: on copies of
binaries, with gd's directories at absolute scratch paths (gd ignores a
relative one):

```sh
export S=$(mktemp -d) GD=$PWD/target/debug/gd
export XDG_STATE_HOME=$S/state XDG_CONFIG_HOME=$S/config GD_PROJECTS_DIR=$S/projects
cp tests/fixtures/shapes $S && cd $S && $GD open shapes
$GD close                       # stops its bridge
```

`gd status` connects to every bridge in its state directory, so run it
like that too. Check a Ghidra API's signature with `javap -cp <jar>
<class>` before using it.

## Test

```sh
cargo test --test e2e cxx                 # one subject of the e2e tests
cargo test --test e2e                     # all of them, with real Ghidra
cargo test --test e2e -- --nocapture      # each phase's time as it ends
./scripts/dev.sh check                    # all that needs no Ghidra: formats, lints, unit, stand-in and docs tests
```

While you work, run the check and the subjects your change touches. Run
everything once, when nothing more is to change: before a push, and
before a release after its review, with [retruth](#retruth).

| Suite | Where | Runs against |
|---|---|---|
| unit tests | `src/` | the Rust code alone: query plans, rendering, the CLI's definition, settings, finding Ghidra and the JDK |
| stand-in tests | `tests/standin.rs` | gd on a socket with set answers: a bridge that hangs, fails or won't end |
| docs tests | `tests/docs.rs` | the pages' links, and each command, option and setting `gd` has |
| e2e tests | `tests/e2e/` | real Ghidra, on the fixtures in `tests/fixtures` |

GitHub runs `./scripts/dev.sh check` on each push to `main` and each pull
request. The e2e tests need Ghidra and a full JDK, so run those yourself:
without them they fail. Three subjects run at once, their bridges on 1 GB of
heap: all of them take seven minutes on a 16 GB laptop (December 2026), none
much more than two. [Each phase and its fixtures](tests/e2e/README.md) have a
page beside them.

| Subject | Covers |
|---|---|
| `program`, `workspace` | imports, unsaved writes, aliases, settings, `prune` |
| `read`, `search`, `bytes` | lists, targets, `dec`, `dis`, searches, raw bytes, layouts |
| `write`, `patches`, `assembler` | every write, its undo, `export`; patches and `fn noret`, taken back in any order; `patch asm` |
| `code`, `memory` | accesses, call arguments, `xref to` memory and tables |
| `cxx`, `objc`, `golang`, `rust` | classes and virtual calls, messages, Go's tables, Rust's literals |
| `ports`, `unwind`, `linux` | the recovery passes, on every processor and format they know; Linux's images and modules |
| `images`, `diff` | kernelcaches, dyld shared caches, two builds compared |
| `bridge`, `gui`, `script` | the protocol, a project another Ghidra serves, scripts and `java` |

### The GUI

The e2e tests have no window, so what only Ghidra's real GUI does is
checked by hand after a change to `bridge/gui/` or a new Ghidra: the plugin
loads (also into a project window whose settings are from before it), a
write shows in the CodeBrowser's listing and decompiler, undo from either
side, `gd open --analyze` of a program on the screen, closing the project
and Ghidra. A compositor with no screen (`WLR_BACKENDS=headless labwc`,
Xwayland in it) runs it away from your session.

### retruth

[A suite](https://github.com/hitori-chan/retruth) gd shares with
[rda](https://github.com/hitori-chan/rda), its sister tool for IDA Pro:
small C, C++ and Rust programs for several processors, and questions about
them whose answers come from the compiler, not from either tool. Its
README has how to run it; do so before a release.

### QA on real binaries

`tests/qa` checks every command on real binaries against nm and objdump.
Run it by hand; each script exits 1 when a check fails. Results:
[Research](docs/RESEARCH.md#qa).

```sh
cargo build --release
tests/qa/build_corpus.sh         # once: builds and opens the corpus (about 5 min)
cd tests/qa
python reads.py                  # reads, against nm and objdump
python writes.py                 # every write, checked by its effect
python processors.py             # AArch64, ARM, Thumb, MIPS, RISC-V, COFF; bash's size; Ctrl-C
python snapshot.py ../../target/qa/snap-NAME   # read-only outputs: take them before and after a refactor, then diff -r
```

- `snapshot.py` asks the bridge itself: `gd raw CMD 'JSON'` sends one
  command of the [wire protocol](docs/ARCHITECTURE.md#wire-protocol) and
  prints the reply; `gd raw` lists them. `gd --help` leaves it out.
- The corpus needs gcc, clang with cross targets (objects only, no cross
  linker), `/usr/bin/bash` and `libz.so.1`.
- `corpus.c` has known functions, a jump table, structures, recursion,
  function pointers, crypto constants and marker strings. `writes.py`
  patches a copy (alias `mut`) and runs the binary it exports.
- All of it is in `$QA_DIR` (default `target/qa`): the binaries in `bin/`,
  a workspace per project (`x86/`, `big/`, `lib/`, `cross/`), and gd's
  state, settings and projects, so it never meets your bridges. The checks
  name programs as `PROJECT:ALIAS` (`-d x86:corpus_O0`). `QA_BIN` picks the
  gd to run.

## Rules

These hold gd together; a change that breaks one needs a reason in
[Architecture](docs/ARCHITECTURE.md#decisions).

1. **Tests never skip** or depend on the environment.
2. **The wire protocol is a contract.** A request is `{v, id, tok, cmd,
   args, prog}`; a reply is `{ok, data}` or `{err: {code, msg, hints}}`,
   plus `notes`. A shape changes in `src/` and `bridge/` together, with a
   test. An incompatible change bumps `proto::API_V` and
   `bridge.Main.API_V` together. The bridge's `help` is the command table:
   e2e asserts the client's `ENVELOPES` are exactly its commands.
3. **The binary never reads the source tree.** `build.rs` embeds the sources
   under `bridge/`; gd compiles them into a cache keyed by their hash.
   `CARGO_MANIFEST_DIR` appears only in `build.rs` and tests.
4. **`Program` objects only on the lane.** Program commands get a `Req`
   (`r.p`); control commands see a `Status` snapshot and answer while the
   lane works.
5. **Every write is one named transaction** (`r.tx("Set comment at " +
   addr, …)`), so `undo` takes it back alone and `undo --list` says what
   it was.
6. **gd never deletes a lock it doesn't own** (`bridge::project_lock_holder`),
   and never touches a project another process holds. Scratch files go in
   the private state dir (`bridge::Scratch`), never `/tmp`.
7. **Human output on a terminal, compact rows in a pipe** (`dis`, `dec`,
   `cg dot` and `script run` print their text in both), whatever runs gd.
   `-o`, `--json` and the `format` setting override.
8. **Heavy crates only behind cargo features** (`setup`).

## Conventions

### Output

- Rows leave out null, empty, false and default fields, and a `function`
  their `loc` names.
- One word per meaning: a category is `kind`, a C type `type`, every `end`
  the last address.
- Addresses are `00105d10` (hex as Ghidra prints them, at least 8
  digits), offsets and values `0x…`, sizes and counts decimal.
- A list over the program shows 100 rows on a terminal, with a note on
  stderr, and all of them in a pipe.
- stderr carries only notes that change what an answer means, as `[gd]
  …` lines (the bridge's `r.notes`).
- An error says what to do next: `error: MSG`, then a `tip:` line for each
  way on (`Err.hint`, `Error::hinted`), as clap prints its own.

### CLI

- One name per command, with no aliases, the same as rda's where it has
  the command. Required values are positional. Listings are `ls [PATTERN]`. A
  comparison's other side is one `OTHER`.
- `gd --help` is built from the clap docs, `cli::GROUPS` and
  `cli::EXAMPLES`, laid out as rustup's. A command's doc comment is one
  short line starting with a verb; the details go in its arguments' help
  and its examples. A second paragraph would switch `--help` to clap's
  long layout (`every_help_is_short` checks).
- Parse with `cli::parse` or `cli::try_parse_from`.
- Environment variables are `GD_*`; Ghidra's own keep their names.

### Rust

- Rust 2024. `#[must_use]` on infallible accessors.
- No `unwrap()` outside tests and `build.rs`. `error::Error` (thiserror)
  maps to the exit codes; `anyhow` at the CLI boundary.
- `rda-common`, shared with [rda](https://github.com/hitori-chan/rda),
  is in rda's repository (`crates/common`): a change is a commit there,
  and `Cargo.toml` here names it (`rev`). To try one that isn't there
  yet: `cargo test --config
  'patch."https://github.com/hitori-chan/rda".rda-common.path="…"'`.

### Java

- Package `bridge` and one below it per area
  ([layout](docs/ARCHITECTURE.md#source-layout)), one concern per file,
  the standard library, Ghidra and Gson only.
- `*Cmds.register(Registry)` lists a class's commands. A handler is
  `static JsonObject x(Req r)`, reads its arguments with
  `r.str/opt/integer/bool/strs` and `r.addr/function/functionExact/symbol/type`,
  and throws `Err.badArgs(…)`, `Err.notFound(…)` with `.hint(…)`.
- Functions by name: `Resolve.functionsNamed` (`FunctionManager` has none).

### Docs

- Each fact has one home; other pages link to it.

  | Page | Holds |
  |---|---|
  | `README.md` | what gd is and how to start |
  | `SECURITY.md` | what to report privately, and what runs with the user's rights |
  | `docs/INSTALL.md` | requirements, building, the GUI plugin, upgrading |
  | `docs/GUIDE.md` | reverse engineering by task |
  | `docs/USAGE.md` | programs, bridges, failures, settings |
  | `docs/COMMANDS.md` | every command, its options and fields |
  | `docs/SYNTAX.md` | targets, filters, output formats, global options |
  | `docs/ARCHITECTURE.md` | how it works now, and why |
  | `docs/PASSES.md` | what each recovery pass does, and how it decides |
  | `docs/GHIDRA.md` | what Ghidra does that isn't documented |
  | `docs/PLAN.md` | what comes next, and what was declined |
  | `docs/RESEARCH.md` | what was measured |
  | `docs/img/` | the pictures, and the data and script that draw them |

- Pages say what is true now. What changed is in the releases' text and
  git's history.
- Plain sentences, a table for options and fields, examples with real
  output. Numbers are measured, with their date when they may change.
- `docs/img/charts.py` draws the charts from `research.json` and the
  README's terminal from `demo.txt`, what gd printed. Change those, never
  an SVG.
- A command, error or tip that changes also changes in the Guide's
  [Common mistakes](docs/GUIDE.md#common-mistakes) and [Quick
  reference](docs/GUIDE.md#quick-reference), where they name it.

## Commits and versions

- One commit per logical change, after the tests pass; every commit
  builds and passes on its own.
- Messages are conventional (`feat:`, `fix:`, `docs:`, `test:`,
  `chore:`), with a short body and no tool attribution.
- Never commit projects, scratch files, or binaries you may not
  redistribute.
- A change to a command's behaviour has a test. A change to what
  commands accept or print bumps the minor version and updates
  [Commands](docs/COMMANDS.md).
- `./scripts/dev.sh release X.Y.Z` puts the version in each file that has
  it, checks, commits and tags it `vX.Y.Z`: push with `git push
  --follow-tags`.
- The pushed tag makes a draft release on GitHub with the Linux binary
  (`./scripts/dev.sh dist` builds the same here). Write in it what a user
  notices, then publish it.
