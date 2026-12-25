//! The options of the commands on whole programs: import, compare, export.

use super::query::{MEMORY_TYPES, QueryOpts, size, uncapped};
use clap::{ArgGroup, Args, Subcommand};
use std::path::PathBuf;

#[derive(Args, Debug, Clone)]
pub struct OpenArgs {
    /// A binary to import, or a program by alias or name [default: -d's
    /// program, else the workspace's default]
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Alias in .gd.toml, the program's name in the project [default:
    /// the file's name]
    #[arg(long, value_name = "ALIAS")]
    pub name: Option<String>,
    /// A fat Mach-O's slice to open, by its architecture: arm64, arm64e,
    /// x86_64 [default: the first]
    #[arg(long, value_name = "ARCH", conflicts_with = "base")]
    pub arch: Option<String>,
    /// A kernelcache's kext to open, by its bundle id or the last part of
    /// it: com.apple.AGXG15C, AGXG15C
    #[arg(long, value_name = "BUNDLE", conflicts_with_all = ["arch", "base", "language"])]
    pub kext: Option<String>,
    /// A dyld shared cache's image to open, by its install path or the last
    /// part of it: QuartzCore, libobjc.A
    #[arg(long, value_name = "IMAGE", conflicts_with_all = ["arch", "kext", "base", "language"])]
    pub image: Option<String>,
    /// The kernel a Linux module is of, for its types and prototypes (BTF):
    /// its vmlinux, or /sys/kernel/btf/vmlinux
    #[arg(long, value_name = "VMLINUX", conflicts_with_all = ["arch", "kext", "image", "base", "analyze"])]
    pub btf: Option<PathBuf>,
    /// Import without analysis
    #[arg(long)]
    pub no_analyze: bool,
    /// Skip the recovery after analysis (plain Ghidra)
    #[arg(long)]
    pub no_recover: bool,
    /// Analyze the program again
    #[arg(long, conflicts_with = "no_analyze")]
    pub analyze: bool,
    /// Import the file again and replace the program; what you had set in it
    /// goes to a file first, for `gd batch`
    #[arg(long)]
    pub fresh: bool,
    /// A Ghidra language (ARM:LE:32:v8; x86:LE:64:default:gcc with its
    /// compiler), not the one the file names; a part (mips) lists those
    /// with it
    #[arg(long, value_name = "ID")]
    pub language: Option<String>,
    /// Load FILE as raw bytes at ADDR (a firmware image; needs --language)
    #[arg(long, value_name = "ADDR", requires = "language")]
    pub base: Option<String>,
}

#[derive(Args, Debug, Clone)]
#[command(group(ArgGroup::new("which").required(true).multiple(true).args(["gone", "unused"])))]
pub struct PruneArgs {
    /// Those whose file is gone: nothing can import them again
    #[arg(long)]
    pub gone: bool,
    /// Those no command used for DAYS days
    #[arg(long, value_name = "DAYS", value_parser = days)]
    pub unused: Option<u64>,
    /// Those that hold what you set, too
    #[arg(long)]
    pub force: bool,
    /// List what would go
    #[arg(short = 'n', long, conflicts_with = "yes")]
    pub dry_run: bool,
    /// Don't ask
    #[arg(short, long)]
    pub yes: bool,
    #[command(flatten)]
    pub q: QueryOpts,
}

/// `60`, `60d`.
fn days(s: &str) -> Result<u64, String> {
    s.strip_suffix('d')
        .unwrap_or(s)
        .parse()
        .map_err(|_| "a number of days".into())
}

#[derive(Subcommand, Debug)]
pub enum ProjCmd {
    /// List the projects in projects_dir
    #[command(mut_arg("limit", uncapped))]
    Ls {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Delete a project, its bridge stopped
    Rm {
        /// A project's name (in projects_dir) or path
        #[arg(value_name = "PROJECT")]
        name: String,
        /// Delete it although its programs hold what you set
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DiffCmd {
    /// Diff the decompiled C of two functions (unified diff)
    Fn(DiffFnArgs),
    /// Diff two byte ranges: the runs that differ
    #[command(mut_arg("limit", uncapped))]
    Data(DiffDataArgs),
    /// Find addresses here in OTHER, another build
    #[command(mut_arg("limit", uncapped))]
    Addr {
        /// Addresses or names (gd help targets), each one a row (-: one a
        /// line on stdin)
        #[arg(value_name = "ADDR", required = true, num_args = 1..)]
        targets: Vec<String>,
        /// The other program: an alias, NAME or PROJECT:NAME, as -d takes
        #[arg(long, value_name = "OTHER")]
        vs: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Match every function with OTHER's, another build
    Prog {
        /// The other program: an alias, NAME or PROJECT:NAME, as -d takes
        #[arg(long, value_name = "OTHER")]
        vs: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List the kexts another kernelcache changed, or one's changed
    /// functions (no Ghidra)
    Images {
        /// The other kernelcache: a file, or an alias opened from one
        #[arg(long, value_name = "OTHER")]
        vs: String,
        /// List this image's functions: a bundle id, or the last part of one
        #[arg(value_name = "IMAGE")]
        image: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Args, Debug, Clone)]
pub struct DiffFnArgs {
    /// A function here
    #[arg(value_name = "FUNC")]
    pub a: String,
    /// Another function here [default: FUNC in --vs]
    #[arg(value_name = "FUNC_B")]
    pub b: Option<String>,
    /// The other program: an alias, NAME or PROJECT:NAME, as -d takes
    #[arg(long, value_name = "OTHER")]
    pub vs: Option<String>,
    /// Lines of context
    #[arg(short = 'U', long, value_name = "N", default_value_t = 3)]
    pub unified: usize,
    /// Mask what differs between builds: addresses, made-up names,
    /// temporaries
    #[arg(long)]
    pub normalize: bool,
    /// Only the similarity and the lines added and removed
    #[arg(long)]
    pub stat: bool,
    /// The functions it calls too, N calls deep: a row for each whose
    /// normalized C differs
    #[arg(long, value_name = "N", requires = "vs", conflicts_with_all = ["unified", "stat"])]
    pub depth: Option<u32>,
}

#[derive(Args, Debug, Clone)]
pub struct DiffDataArgs {
    /// An address or name (gd help targets)
    #[arg(value_name = "ADDR")]
    pub address: String,
    /// Bytes
    #[arg(value_name = "LEN", value_parser = size)]
    pub len: usize,
    /// The other program: an alias, NAME or PROJECT:NAME, as -d takes
    #[arg(long, value_name = "OTHER")]
    pub vs: Option<String>,
    /// The other side's address [default: ADDR]; without --vs, in this
    /// program
    #[arg(long, value_name = "ADDR")]
    pub vs_addr: Option<String>,
    /// Compare values: u8…u64, i8…i64, ptr (pointers by what they point to)
    #[arg(long = "as", value_name = "TYPE", value_parser = MEMORY_TYPES, hide_possible_values = true)]
    pub as_: Option<String>,
    #[command(flatten)]
    pub q: QueryOpts,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// For OTHER, another build: each address moved to its match there
    #[arg(long = "for", value_name = "OTHER")]
    pub for_: Option<String>,
    /// Write them to FILE [default: print them]
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Write over a FILE that holds settings this program lacks
    #[arg(long, requires = "out")]
    pub force: bool,
}
