# Install

gd runs on Linux, with Ghidra 12.2 or later.

- [Requirements](#requirements)
- [Build it](#build-it)
- [Pre-built binary](#pre-built-binary)
- [Without a Ghidra](#without-a-ghidra)
- [Check the setup](#check-the-setup)
- [Ghidra's GUI](#ghidras-gui)
- [Upgrade](#upgrade)
- [Uninstall](#uninstall)

## Requirements

| Component | Version | For |
|---|---|---|
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | 12.2 or later | everything; gd runs it headless |
| A full JDK, with `javac` | 25 or later | running Ghidra and compiling gd's bridge |
| [Rust](https://rustup.rs) | 1.101 or later | building gd; the pre-built binary needs none |

gd finds Ghidra by itself, on `PATH` or in the [usual
places](USAGE.md#ghidra-and-the-jdk); `gd cfg set install_dir DIR` names
another. The JDK is the one Ghidra's launcher picks.

gd is one file. It carries the sources of its bridge, the Java part that
runs inside Ghidra, and compiles them against your Ghidra on first use, so
nothing else is installed.

## Build it

```sh
git clone https://github.com/hitori-chan/gd && cd gd
cargo install --path . --locked
```

That puts `gd` in `~/.cargo/bin`, which has to be on your `PATH`.

## Pre-built binary

Each [release](https://github.com/hitori-chan/gd/releases/latest) has one
for x86-64. It needs no library of the system's, so it runs on any
distribution:

```sh
curl -fLO https://github.com/hitori-chan/gd/releases/latest/download/gd-x86_64-unknown-linux-musl.tar.gz
tar -xzf gd-x86_64-unknown-linux-musl.tar.gz
install -D gd/gd ~/.local/bin/gd     # or another directory on your PATH
```

## Without a Ghidra

`gd setup` downloads one. A release's binary has it; one you build has it
with `--features setup`, as it pulls in an HTTP client.

```sh
gd setup                       # the latest release, into ~/.local/share/ghidra
gd setup --dir ~/opt
```

Its last line says whether gd runs this one now. Another Ghidra on `PATH`,
the one that ran last or one in `/opt/ghidra` goes first, and a place of
your own is one gd doesn't look in: `gd cfg set install_dir DIR` settles
it.

## Check the setup

```console
$ gd doctor
check           ok  detail
gd              ok  0.16.0 (bridge api 11)
config          ok  ~/.config/gd/config.toml (not created)
workspace       ok  none
ghidra          ok  /opt/ghidra (12.2, PATH ghidra)
jdk             ok  /usr/lib/jvm/java-27-openjdk (27, from Ghidra launcher)
bridge compile  ok  /home/me/.local/state/gd/cache/91782eb3056f1f5b
gui plugin      -   not installed: `gd gui install` lets gd work on the project open in Ghidra's GUI
project locks   ok  no stale locks
```

A failing line says what to fix; `-` is something optional. Then [get
started on a binary](GUIDE.md#get-started-on-a-binary).

## Ghidra's GUI

```sh
gd gui install                   # the plugin; gd gui uninstall removes it
```

From Ghidra's next start, gd works on the project you open in the GUI
([Usage](USAGE.md#ghidras-gui)). The plugin is the module `gd` in Ghidra's
settings directory for its version
(`~/.config/ghidra/ghidra_12.2_PUBLIC/Extensions`), on in the project
window (File > Configure > Utility); there is nothing to turn on. Ghidra's
own list of extensions doesn't have it: `gd gui uninstall` removes it. The
plugin serves the gd that installed it: with another `$XDG_STATE_HOME`,
install it again.

## Upgrade

Install it again, the same way, after a `git pull` if you build it. A
bridge built from the old sources is restarted by the next command, its
programs saved first. The plugin in Ghidra's GUI
is not: `gd gui install` again, then restart Ghidra.

A setting the new gd doesn't have ends every command with an error that says
how to take it out (`gd cfg unset KEY`).

## Uninstall

```sh
gd close                         # in each workspace with a running bridge
gd gui uninstall                 # if you installed the plugin
cargo uninstall gd               # or, the pre-built one: rm ~/.local/bin/gd
```

gd's files are in three places. Delete them to remove its projects, caches
and settings, after [`gd export`](COMMANDS.md#gd-export) of the work you
want to keep, and a look into `replaced/`:

| Directory | Holds |
|---|---|
| `~/gd-projects` (`projects_dir`) | the Ghidra projects gd made: the only copy of the names, types and comments you set |
| `~/.local/state/gd` (`$XDG_STATE_HOME/gd`) | the bridge builds, compiled scripts, endpoints and logs; in `replaced/`, a file of what you had set in each program that `gd open --fresh` replaced, and the only copy: `gd batch FILE` sets it again |
| `~/.config/gd` (`$XDG_CONFIG_HOME/gd`) | the global settings |

Each workspace also has its `.gd.toml` (and `.gd.local.toml`), and a
Ghidra from `gd setup` is in `~/.local/share/ghidra`.
