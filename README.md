<div align="center">

# gd

**Ghidra from the command line**

[![check](https://img.shields.io/github/actions/workflow/status/hitori-chan/gd/check.yml?branch=main&style=flat-square&label=check)](https://github.com/hitori-chan/gd/actions/workflows/check.yml)
[![Ghidra
12.2](https://img.shields.io/badge/Ghidra-12.2-2a78d6?style=flat-square)](docs/INSTALL.md#requirements)
[![Platform:
Linux](https://img.shields.io/badge/platform-Linux-555?style=flat-square)](docs/INSTALL.md)
[![Rust
1.101+](https://img.shields.io/badge/Rust-1.101+-b7410e?style=flat-square)](docs/INSTALL.md#build-it)
[![License:
GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-1baf7a?style=flat-square)](LICENSE)

[Install](#installation) · [Quick start](#quick-start) ·
[Guide](docs/GUIDE.md) · [Commands](docs/COMMANDS.md)

</div>

gd asks Ghidra one question per command: what a function does, who calls
it, who writes a member, what a vtable holds. Ghidra runs headless in the
background, one process per project, and stays up between commands. gd can
also work on the project you have open in Ghidra's GUI.

<p align="center">
  <img src="docs/img/demo.svg" width="100%" alt="Four gd commands on a macOS kernel extension: the callers of a virtual method as a tree, through the virtual calls of its callers; a structure's member given its type; the decompiled C, which now reads (*this->fw->vtbl->bootFirmware)(this->fw); and the three places that write the member">
</p>

## Highlights

- **Fast**: a command takes about 8 ms once Ghidra is running.
- **Made for pipes**: tables on a terminal, compact rows in a pipe, and
  JSON, CSV or TSV on request.
- **[What Ghidra leaves out](docs/PASSES.md)**, added as a binary is
  opened: functions it splits, misses or makes of data, switches it can't
  read, an object file's relocations, a Linux module's code behind a
  warning.
- **C++ and [virtual calls](docs/GUIDE.md#find-virtual-calls)**: classes
  from RTTI, vtable symbols and IOKit, and arm64e virtual calls named by
  their PAC discriminator.
- **[Memory accesses](docs/GUIDE.md#find-what-reads-and-writes-memory)**:
  who reads and writes a structure's member, or memory behind a global
  pointer, and a function's own loads and stores.
- **[Search](docs/GUIDE.md#search-code-and-data)** of text, bytes, system
  registers, constants however the code builds them, and every function's
  C at once.
- **[Apple binaries](docs/GUIDE.md#read-a-kernelcaches-kext)**:
  kernelcaches and dyld shared caches, Objective-C message sends, IOKit
  external methods and system calls.
- **[Linux kernels and modules](docs/GUIDE.md#read-a-linux-module)**, and
  eBPF programs: prototypes and structures from the types they carry (BTF),
  warnings with their file and line, the code behind static keys.
- **[Go](docs/GUIDE.md#read-a-go-program) and Rust programs**, stripped
  or not: Go's functions by their names, on x86-64 and arm64 with their
  parameters and types, and each Rust literal as a string of its own.
- **[Undo and replay](docs/GUIDE.md#keep-your-work-across-rebuilds)**:
  changes can be undone, and your work exports as commands that rebuild it
  on a fresh import.
- **[Builds compared](docs/GUIDE.md#compare-two-builds)**: every function
  matched, stripped or not, and two whole kernelcaches without Ghidra.
- **[Java](docs/GUIDE.md#script-ghidra)** when no command answers: `gd java
  'CODE'` runs on the program in a tenth of a second.

## Installation

gd needs Linux, Ghidra 12.2 or later and a full JDK, 25 or later
([Requirements](docs/INSTALL.md#requirements)). The binary of the [latest
release](https://github.com/hitori-chan/gd/releases/latest) is for x86-64:

```sh
mkdir -p ~/.local/bin
curl -fL https://github.com/hitori-chan/gd/releases/latest/download/gd-x86_64-unknown-linux-musl.tar.gz |
  tar -xz -C ~/.local/bin --strip-components=1 gd/gd
gd doctor                           # checks the setup
```

Or [build it](docs/INSTALL.md#build-it) with Rust.

## Quick start

```sh
gd open kext.macho                                    # analyse a binary, once
gd fn ls firmware                                     # functions by name
gd dec AGXArmFirmware::bootFirmware                   # decompiled C
gd find calls AGXFirmware::bootFirmware               # every call, virtual ones too
gd type field AGXAccelerator 0x578 fw 'AGXFirmware *' # give a member its type
gd xref to AGXAccelerator.fw                          # who reads and writes it
gd export --out notes.gd                              # your work, as commands
```

`gd --help` lists the commands, and `gd help COMMAND` explains one. The
Guide starts with [which command answers which
question](docs/GUIDE.md#which-command).

> [!NOTE]
> gd is at 0.x: a minor release can change commands and their output.

## Documentation

| To use gd | |
|---|---|
| [Install](docs/INSTALL.md) | requirements, building, Ghidra's GUI, upgrading |
| [Guide](docs/GUIDE.md) | reverse engineering by task, with examples |
| [Usage](docs/USAGE.md) | programs, Ghidra processes, settings, when something fails |
| [Commands](docs/COMMANDS.md) | every command, its options and fields |
| [Syntax](docs/SYNTAX.md) | targets, filters, output formats, exit codes |

| How it works | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | the parts, and the decisions behind them |
| [Recovery passes](docs/PASSES.md) | what gd adds to Ghidra's analysis, and how it decides |
| [Ghidra notes](docs/GHIDRA.md) | what Ghidra does that isn't documented |
| [Research](docs/RESEARCH.md) | what was measured of Ghidra and gd |

[Contributing](CONTRIBUTING.md) has the setup, the tests and the
conventions, and the [Plan](docs/PLAN.md) what comes next.

## Also try

**[rda](https://github.com/hitori-chan/rda)** does for IDA what gd does for
Ghidra, with much the same commands and output. Where the two answers
differ is where to look closer.

## License

[GPL-3.0](LICENSE) or later. Copyright (C) 2026 hitori-chan. gd is an
independent project, not affiliated with Ghidra or the National Security
Agency.

Three test programs hold parts of their language's runtime, under its own
license: [Go's](tests/fixtures/go-LICENSE) in `goclient`,
[Rust's](tests/fixtures/rust-LICENSE) in `literals.so` and
`literals_arm64.so`.
