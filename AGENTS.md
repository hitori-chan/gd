# Agent instructions

gd is a command line for Ghidra: a Rust CLI, and a Java bridge that runs
inside a headless Ghidra. It asks Ghidra and prints what Ghidra knows; it
is no other decompiler. Linux only.

- [CONTRIBUTING.md](CONTRIBUTING.md) is the guide: its setup, tests, rules
  and conventions apply to you.
- [Architecture](docs/ARCHITECTURE.md) says how it works, and
  [Recovery passes](docs/PASSES.md) what each pass does. Read the
  [Decisions](docs/ARCHITECTURE.md#decisions) and the [Ghidra
  notes](docs/GHIDRA.md) before changing behaviour.
- [Research](docs/RESEARCH.md) has the measurements behind the passes, and
  the [Plan](docs/PLAN.md) what is next.

## Versions

Only the latest of everything: Ghidra, the JDK, Rust, the crates. No code
for older ones, nor for what an older gd left behind.

## Never

- Skip a test, or make one depend on the environment: `tests/e2e/` fails
  without Ghidra and a JDK.
- Touch a bridge gd didn't start for you, or a project someone else is
  using. Run gd, tests and QA on copies, with `XDG_STATE_HOME`,
  `XDG_CONFIG_HOME` and `GD_PROJECTS_DIR` at absolute scratch paths;
  `gd status` connects to every bridge in its state directory.
- Delete a Ghidra project lock gd doesn't own.
- Run several analyses at once: each Ghidra takes a quarter of the memory
  for its heap (2 to 8 GB) and more. Import one program at a time, and `gd
  close` scratch bridges.
- Make the binary read the source tree: `build.rs` embeds the bridge.
- Change a request or reply shape in only one of `src/` and `bridge/`, or
  without a test.
- Hold the program lane with work that can't be cancelled: check
  `r.checkCancelled()` in loops.
- Give a partial or uncertain answer that reads like a whole one: fail,
  or say so in a note.

## Ghidra pitfalls

The commonest; [Ghidra notes](docs/GHIDRA.md) has the rest.

- After an edit to `bridge/`, `cargo build`: the binary carries the
  sources, and a running bridge from other sources restarts on the next
  command. `gd doctor` compile-checks them.
- A write goes in `r.tx(NAME, …)`, named for what it changes; `CParser`
  and `DataTypeParser` open transactions of their own inside it.
- An empty structure reports length 1: check `isNotYetDefined()`.
- Decompiled C comes from `DecompileCmds.c(dr)`, never `getC()`;
  demangled names from `Names.qualified(d)`.

## Before you commit

1. `./scripts/dev.sh check` and the e2e subjects your change touches pass:
   `cargo test --test e2e cxx`. All of `cargo test` runs once, before a
   push, when nothing more is to change: not after each fix.
2. The change follows [Commits and
   versions](CONTRIBUTING.md#commits-and-versions): one logical change, a
   conventional message with a short body and no tool attribution, a test
   for changed behaviour, the version and [Commands](docs/COMMANDS.md) for
   changed input or output, and [Recovery passes](docs/PASSES.md) for a
   changed pass.
3. No projects, scratch files, or binaries you may not redistribute.
