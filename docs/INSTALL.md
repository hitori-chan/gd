# Install

gd runs on Linux, with Ghidra 12.2 or later.

- [Requirements](#requirements)
- [Build and install](#build-and-install)
- [Check the setup](#check-the-setup)
- [Ghidra's GUI](#ghidras-gui)
- [Upgrade](#upgrade)
- [Uninstall](#uninstall)

## Requirements

| Component | Version | For |
|---|---|---|
| Linux | | everything: gd runs on Linux only |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | 12.2 or later | everything; gd runs it headless |
| A full JDK, with `javac` | 25 or later | running Ghidra and compiling gd's bridge |
| [Rust](https://rustup.rs) | 1.100 or later | building gd |

gd finds Ghidra by itself, in this order: `GHIDRA_INSTALL_DIR` or the
`install_dir` setting, `ghidra` on `PATH`, the install Ghidra last ran
from, `/opt/ghidra`, `/usr/share/ghidra`, `/usr/local/ghidra`, then the
newest `ghidra*` directory in `/opt`, `~` and `~/.local/share/ghidra`. The
JDK is the one Ghidra's launcher picks (`JAVA_HOME_OVERRIDE` in
`<install>/support/launch.properties` sets it).

## Build and install

The binary carries the bridge's Java sources and compiles them against
your Ghidra on first use, so nothing else is installed.

```sh
git clone https://github.com/hitori-chan/gd && cd gd
cargo install --path . --locked      # into ~/.cargo/bin
```

Without a Ghidra, `gd setup` downloads one. It is behind a cargo feature,
as it pulls in an HTTP client:

```sh
cargo install --path . --locked --features setup
gd setup                       # the latest release, into ~/.local/share/ghidra
gd setup --dir ~/opt
```

## Check the setup

```console
$ gd doctor
check           ok  detail
gd              ok  0.13.0 (bridge api 11)
config          ok  ~/.config/ghidra/ghidra.toml (not created)
workspace       ok  none
ghidra          ok  /opt/ghidra (12.2, PATH ghidra)
jdk             ok  /usr/lib/jvm/java-27-openjdk (27, from Ghidra launcher)
bridge compile  ok  /home/me/.local/state/ghidra/cache/91782eb3056f1f5b
gui plugin      -   not installed: gd gui install lets gd work on the project open in Ghidra's GUI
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

Build and install again. A bridge built from the old sources is restarted
by the next command, its programs saved first. The plugin in Ghidra's GUI
is not: `gd gui install` again, then restart Ghidra.

A setting the new gd doesn't have ends every command with an error that says
how to take it out. Coming from before 0.10, that is BinDiff's two, which gd
no longer uses: `gd cfg unset bindiff.binexport`, then
`gd cfg unset bindiff.differ`.

## Uninstall

```sh
gd close                         # in each workspace with a running bridge
gd gui uninstall                 # if you installed the plugin
cargo uninstall gd
```

gd's files are in three places. Delete them to remove its projects,
caches and settings:

| Directory | Holds |
|---|---|
| `~/gd-projects` (`projects_dir`) | the Ghidra projects gd made |
| `~/.local/state/ghidra` (`$XDG_STATE_HOME/ghidra`) | the bridge builds, compiled scripts, endpoints and logs |
| `~/.config/ghidra/ghidra.toml` (`$XDG_CONFIG_HOME`) | the global settings |

Each workspace also has its `.ghidra.toml`.
