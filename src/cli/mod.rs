//! Command-line grammar.

mod help;
mod program;
mod query;
mod read;
mod tools;
mod write;

pub use help::STYLES;
pub use program::*;
pub use query::{QueryOpts, size};
pub use read::*;
pub use tools::*;
pub use write::*;

pub use crate::words::{parse, try_parse_from};
use clap::builder::StyledStr;

use clap::{CommandFactory, Parser, Subcommand};
use help::{EXAMPLES, examples, global_footer, menu};
use query::uncapped;

#[derive(Parser, Debug)]
#[command(
    name = "gd",
    version,
    about = "Ghidra from the command line",
    styles = STYLES,
    arg_required_else_help = true,
    // `gd help` is ours: topics and per-command help.
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// The program: an alias, a binary or PROJECT:NAME [default: the workspace's]
    #[arg(short = 'd', long, global = true, value_name = "DB", hide = true)]
    pub db: Option<String>,

    /// Output format: table, compact, json, jsonl, csv, tsv, ids, tree, c, asm
    #[arg(short = 'o', long, global = true, value_name = "FORMAT", hide = true,
          value_parser = crate::render::Format::parse)]
    pub format: Option<crate::render::Format>,

    /// Print JSON, as -o json
    #[arg(long, global = true, hide = true)]
    pub json: bool,

    /// Print no notes on stderr; a cut list still says so
    #[arg(short, long, global = true, hide = true)]
    pub quiet: bool,

    /// Print timings on stderr
    #[arg(short, long, action = clap::ArgAction::Count, global = true, hide = true)]
    pub verbose: u8,

    /// Seconds Ghidra may spend on the command [default: timeout.call]
    // The bridge and the decompiler count milliseconds in an int.
    #[arg(long, global = true, value_name = "SECS", hide = true,
          value_parser = clap::value_parser!(u32).range(..=i64::from(i32::MAX / 1000)))]
    pub timeout: Option<u32>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    // ── program ───────────────────────────────────────────────────────────
    /// Import a binary, or open a program
    Open(OpenArgs),
    /// Show the program summary
    Info {
        /// Also count defined data, comments and references (slower)
        #[arg(long)]
        stats: bool,
        /// Fields to keep, in order; -a,b drops instead
        #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
        fields: Option<String>,
    },
    /// List the workspace's programs
    #[command(mut_arg("limit", uncapped))]
    Ls {
        /// Every program of every project in projects_dir
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Set or show the default program
    Use {
        /// An alias, a binary, NAME or PROJECT:NAME
        // Its own id: the global -d's would fill it from `gd -d x use`.
        #[arg(id = "use_db", value_name = "DB")]
        db: Option<String>,
    },
    /// Save the program
    Save,
    /// Save the project's programs and stop its bridge
    Close {
        /// Discard changes since the last save
        #[arg(long)]
        no_save: bool,
    },
    /// List the bridges gd can reach
    #[command(mut_arg("limit", uncapped))]
    Status {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Delete programs from their projects
    Rm {
        /// Aliases, binaries, NAMEs or PROJECT:NAMEs: all are deleted, or none
        #[arg(id = "rm_db", value_name = "DB", required = true)]
        db: Vec<String>,
        /// Delete them although they hold what you set (what gd export writes)
        #[arg(long)]
        force: bool,
    },
    /// List and delete Ghidra projects
    Proj {
        #[command(subcommand)]
        cmd: ProjCmd,
    },
    /// Delete programs nothing uses, or whose file is gone
    #[command(mut_arg("limit", uncapped))]
    Prune(PruneArgs),

    // ── code ──────────────────────────────────────────────────────────────
    /// Disassemble an address or a function
    #[command(mut_arg("limit", uncapped))]
    Dis(DisArgs),
    /// Decompile functions
    Dec(DecArgs),
    /// List, inspect, create and delete functions
    Fn {
        #[command(subcommand)]
        cmd: FnCmd,
    },
    /// List references to or from an address
    Xref {
        #[command(subcommand)]
        cmd: XrefCmd,
    },
    /// Show a function's callers or callees
    Cg {
        #[command(subcommand)]
        cmd: CgCmd,
    },
    /// Describe addresses
    #[command(mut_arg("limit", uncapped))]
    Addr {
        /// Addresses or names (gd help targets), each one a row: name+offset,
        /// block, file offset, function, instruction or data, references
        #[arg(value_name = "ADDR", required = true, num_args = 1..)]
        targets: Vec<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List C++ and Objective-C classes, their members and vtables
    Class {
        #[command(subcommand)]
        cmd: ClassCmd,
    },

    // ── data ──────────────────────────────────────────────────────────────
    /// Show memory blocks, read memory, list defined data
    Mem {
        #[command(subcommand)]
        cmd: MemCmd,
    },
    /// List, inspect, rename and remove symbols
    Sym {
        #[command(subcommand)]
        cmd: SymCmd,
    },
    /// List strings and where they are used
    Str {
        #[command(subcommand)]
        cmd: StrCmd,
    },
    /// List, show, create, edit and apply types
    Type {
        #[command(subcommand)]
        cmd: TypeCmd,
    },
    /// Search strings, bytes, constants, instructions, calls and C
    Find {
        #[command(subcommand)]
        cmd: FindCmd,
    },

    // ── annotate ──────────────────────────────────────────────────────────
    /// List, rename and retype a function's local variables
    Lvar {
        #[command(subcommand)]
        cmd: LvarCmd,
    },
    /// List, set and remove comments
    Cmt {
        #[command(subcommand)]
        cmd: CmtCmd,
    },
    /// Tag functions and other addresses to track work
    Tag {
        #[command(subcommand)]
        cmd: TagCmd,
    },
    /// Patch bytes and write the patched binary
    Patch {
        #[command(subcommand)]
        cmd: PatchCmd,
    },
    /// Undo and redo writes
    Undo {
        /// The last N writes, or with --redo the last N undone
        #[arg(short = 'n', value_name = "N", default_value_t = 1)]
        num: usize,
        /// Bring back what the last undo reverted
        #[arg(long)]
        redo: bool,
        /// List the writes since the program opened, newest first
        #[arg(long, conflicts_with = "redo")]
        list: bool,
    },

    // ── tools ─────────────────────────────────────────────────────────────
    /// Compare functions, data, programs or kernelcaches
    Diff {
        #[command(subcommand)]
        cmd: DiffCmd,
    },
    /// Run Java on the program
    #[command(mut_arg("limit", uncapped))]
    Java(JavaArgs),
    /// Run and list GhidraScripts
    Script {
        #[command(subcommand)]
        cmd: ScriptCmd,
    },
    /// Run gd commands from a file
    Batch(BatchArgs),
    /// Write what you set in a program as gd commands
    Export(ExportArgs),
    /// Send a bridge command (no args: list them)
    #[command(hide = true, mut_arg("limit", uncapped))]
    Raw(RawArgs),

    // ── setup ─────────────────────────────────────────────────────────────
    /// Show and change settings
    Cfg {
        #[command(subcommand)]
        cmd: Option<CfgCmd>,
    },
    /// Check Ghidra, the JDK, the bridge build and locks
    Doctor {
        /// Remove unheld project locks and stale endpoint files
        #[arg(long)]
        clear_stale: bool,
    },
    /// Install or remove gd's plugin for Ghidra's GUI
    Gui {
        #[command(subcommand)]
        cmd: GuiCmd,
    },
    #[cfg(feature = "setup")]
    /// Download and install Ghidra
    Setup(SetupArgs),
    /// Show help for a command or a topic
    Help {
        /// A command (dec, xref to) or a topic: targets, filter, formats, java, workspace
        #[arg(value_name = "TOPIC")]
        topic: Vec<String>,
    },
}

/// The full command tree: the derive, the grouped top-level help, the
/// examples, and a global-options footer on every subcommand's help (the
/// global flags are hidden there to keep it short).
#[must_use]
pub fn command() -> clap::Command {
    let root = Cli::command();
    let footer = global_footer(&root);
    let menu = menu(&root);
    fn add(c: clap::Command, path: &str, footer: &StyledStr) -> clap::Command {
        let path = if path.is_empty() {
            c.get_name().to_string()
        } else {
            format!("{path} {}", c.get_name())
        };
        let after = match EXAMPLES.iter().find(|e| e.0 == path) {
            Some((_, lines)) => {
                let mut t = examples(lines);
                t.push_str("\n\n");
                t.push_str(&footer.ansi().to_string());
                StyledStr::from(t)
            }
            None => footer.clone(),
        };
        c.after_help(after)
            .mut_subcommands(|s| add(s, &path, footer))
    }
    root.mut_subcommands(|s| add(s, "", &footer))
        .override_usage(format!(
            "{lit}gd{lit:#} [OPTIONS] <COMMAND>",
            lit = STYLES.get_literal()
        ))
        .help_template(menu)
}

impl Commands {
    /// The command's list options, if it prints rows.
    #[must_use]
    pub fn query_opts(&self) -> Option<&QueryOpts> {
        Some(match self {
            Commands::Ls { q, .. }
            | Commands::Status { q }
            | Commands::Proj {
                cmd: ProjCmd::Ls { q },
            }
            | Commands::Prune(PruneArgs { q, .. })
            | Commands::Addr { q, .. }
            | Commands::Fn {
                cmd: FnCmd::Ls { q, .. } | FnCmd::Gaps { q, .. } | FnCmd::Mem { q, .. },
            }
            | Commands::Xref {
                cmd: XrefCmd::To { q, .. } | XrefCmd::From { q, .. },
            }
            | Commands::Cg {
                cmd: CgCmd::Callers { q, .. } | CgCmd::Callees { q, .. },
            }
            | Commands::Class {
                cmd:
                    ClassCmd::Ls { q, .. }
                    | ClassCmd::Fields { q, .. }
                    | ClassCmd::External { q, .. }
                    | ClassCmd::Slots { q, .. },
            }
            | Commands::Mem {
                cmd: MemCmd::Map { q } | MemCmd::Read { q, .. } | MemCmd::Data { q, .. },
            }
            | Commands::Sym {
                cmd: SymCmd::Ls { q, .. },
            }
            | Commands::Str {
                cmd: StrCmd::Ls { q, .. },
            }
            | Commands::Type {
                cmd: TypeCmd::Ls { q, .. },
            }
            | Commands::Find {
                cmd:
                    FindCmd::Str { q, .. }
                    | FindCmd::Bytes { q, .. }
                    | FindCmd::Const { q, .. }
                    | FindCmd::Insn { q, .. }
                    | FindCmd::Sysreg { q, .. }
                    | FindCmd::Calls { q, .. }
                    | FindCmd::C { q, .. }
                    | FindCmd::Crypto { q },
            }
            | Commands::Lvar {
                cmd: LvarCmd::Ls { q, .. },
            }
            | Commands::Cmt {
                cmd: CmtCmd::Ls { q, .. },
            }
            | Commands::Tag {
                cmd: TagCmd::Ls { q, .. },
            }
            | Commands::Patch {
                cmd: PatchCmd::Ls { q },
            }
            | Commands::Diff {
                cmd: DiffCmd::Prog { q, .. } | DiffCmd::Addr { q, .. } | DiffCmd::Images { q, .. },
            }
            | Commands::Script {
                cmd: ScriptCmd::Ls { q, .. },
            } => q,
            Commands::Dis(a) => &a.q,
            Commands::Diff {
                cmd: DiffCmd::Data(a),
            } => &a.q,
            Commands::Raw(a) => &a.q,
            Commands::Java(a) => &a.q,
            _ => return None,
        })
    }

    /// Rows whose number is what was asked for: no default cap.
    #[must_use]
    pub fn uncapped(&self) -> bool {
        matches!(
            self,
            Commands::Ls { .. }
                | Commands::Status { .. }
                | Commands::Proj { .. }
                | Commands::Prune(_)
                | Commands::Addr { .. }
                | Commands::Dis(_)
                | Commands::Fn {
                    cmd: FnCmd::Mem { .. }
                }
                | Commands::Class {
                    cmd: ClassCmd::Fields { .. } | ClassCmd::Slots { .. }
                }
                | Commands::Mem {
                    cmd: MemCmd::Map { .. } | MemCmd::Read { .. }
                }
                | Commands::Lvar { .. }
                | Commands::Raw(_)
                | Commands::Java(_)
                | Commands::Diff {
                    cmd: DiffCmd::Data(_) | DiffCmd::Addr { .. }
                }
        )
    }

    /// The positional `ls PATTERN`, if any.
    #[must_use]
    pub fn pattern(&self) -> Option<&str> {
        match self {
            Commands::Fn {
                cmd: FnCmd::Ls { pattern, .. },
            }
            | Commands::Sym {
                cmd: SymCmd::Ls { pattern, .. },
            }
            | Commands::Str {
                cmd: StrCmd::Ls { pattern, .. },
            }
            | Commands::Type {
                cmd: TypeCmd::Ls { pattern, .. },
            }
            | Commands::Cmt {
                cmd: CmtCmd::Ls { pattern, .. },
            }
            | Commands::Class {
                cmd: ClassCmd::Ls { pattern, .. } | ClassCmd::External { pattern, .. },
            } => pattern.as_deref(),
            _ => None,
        }
    }

    /// The `--start`/`--end` range that travels with the fetch.
    #[must_use]
    pub fn range(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Commands::Fn {
                cmd: FnCmd::Ls { start, end, .. },
            }
            | Commands::Mem {
                cmd: MemCmd::Data { start, end, .. },
            } => (start.as_deref(), end.as_deref()),
            _ => (None, None),
        }
    }

    /// Whether the command talks to the program's bridge (started on
    /// demand).
    #[must_use]
    pub fn requires_bridge(&self) -> bool {
        match self {
            // These manage their bridges themselves: a new project has none
            // before its first import.
            Commands::Open(_)
            | Commands::Ls { .. }
            | Commands::Use { .. }
            | Commands::Close { .. }
            | Commands::Status { .. }
            | Commands::Rm { .. }
            | Commands::Proj { .. }
            | Commands::Prune(_)
            | Commands::Cfg { .. }
            | Commands::Script {
                cmd: ScriptCmd::Ls { .. },
            }
            | Commands::Diff {
                cmd: DiffCmd::Images { .. },
            }
            | Commands::Batch(_)
            | Commands::Doctor { .. }
            | Commands::Gui { .. }
            | Commands::Help { .. } => false,
            #[cfg(feature = "setup")]
            Commands::Setup(_) => false,
            _ => true,
        }
    }
}

/// `gd` and the words of `line`, split as `gd batch` splits it.
#[cfg(test)]
pub(crate) fn argv(line: &str) -> Vec<std::ffi::OsString> {
    let words = crate::cmds::tools::batch_tokens(line).unwrap();
    std::iter::once("gd".into())
        .chain(words.into_iter().map(Into::into))
        .collect()
}

#[cfg(test)]
mod tests;
