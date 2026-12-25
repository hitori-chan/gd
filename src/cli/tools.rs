//! The options of scripts, batches, raw requests and settings.

use super::query::QueryOpts;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct JavaArgs {
    /// Java statements (gd help java); the last expression's value is the
    /// answer; - reads them from stdin, as no CODE and no -F does
    #[arg(value_name = "CODE", conflicts_with = "file")]
    pub code: Option<String>,
    /// Run this file (-: stdin)
    #[arg(short = 'F', long, value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// The code's args; paths (./x, ../x, existing files) are made absolute
    #[arg(last = true)]
    pub args: Vec<String>,
    #[command(flatten)]
    pub q: QueryOpts,
}

#[derive(Subcommand, Debug)]
pub enum ScriptCmd {
    /// Run a GhidraScript on the program; its arguments go after --
    Run {
        /// Foo.java (compiled and cached) or Foo.class; a bare name is
        /// looked up in scripts_dir, then among Ghidra's own scripts
        #[arg(value_name = "FILE")]
        script: PathBuf,
        /// Fail unless the script writes PATH (with at least MIN_ROWS
        /// lines); repeatable
        #[arg(long, value_name = "PATH[:MIN_ROWS]")]
        expect: Vec<String>,
        /// --expect files may be empty
        #[arg(long)]
        allow_empty: bool,
        /// Script arguments; paths (./x, ../x, existing files) are made
        /// absolute
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// List scripts: scripts_dir's, then Ghidra's own
    Ls {
        /// Part of the name or description, any case
        pattern: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Args, Debug)]
pub struct BatchArgs {
    /// gd commands, one per line, quoted as in a shell, # comments (- or
    /// none: stdin)
    #[arg(value_name = "FILE", default_value = "-", hide_default_value = true)]
    pub file: PathBuf,
    /// Run the rest after a failing line
    #[arg(long)]
    pub keep_going: bool,
}

#[derive(Args, Debug)]
pub struct RawArgs {
    /// Bridge command (omit to list them)
    #[arg(value_name = "CMD")]
    pub command: Option<String>,
    /// JSON arguments
    #[arg(value_name = "JSON", default_value = "{}")]
    pub json_args: String,
    /// Act on the reply's rows (the reply is printed as is without them)
    #[command(flatten)]
    pub q: QueryOpts,
}

#[cfg(feature = "setup")]
#[derive(Args, Debug)]
pub struct SetupArgs {
    /// Install directory (default: ~/.local/share/ghidra, where discovery
    /// looks)
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum GuiCmd {
    /// Put gd's plugin into Ghidra's GUI (it loads as Ghidra starts)
    Install,
    /// Take the plugin out again
    Uninstall,
}

#[derive(Subcommand, Debug)]
pub enum CfgCmd {
    /// List every setting, its value and where it comes from
    Ls,
    /// Print one setting's value
    Get {
        /// Setting: install_dir, project, limit, timeout.read, … (gd cfg)
        key: String,
    },
    /// Set a setting in the global config file (--local: the workspace's)
    Set {
        /// Setting: install_dir, project, limit, timeout.read, … (gd cfg)
        key: String,
        /// New value
        value: String,
        /// In the workspace's .ghidra.toml (or a new ./.ghidra.toml)
        #[arg(long)]
        local: bool,
    },
    /// Remove a setting from the global config file (--local: the
    /// workspace's)
    Unset {
        /// Setting: install_dir, project, limit, timeout.read, … (gd cfg)
        key: String,
        /// From the workspace's .ghidra.toml
        #[arg(long)]
        local: bool,
    },
}
