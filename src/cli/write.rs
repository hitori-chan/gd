//! The options of the commands that change a program.

use super::query::{QueryOpts, size, uncapped};
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum TypeCmd {
    /// List structures, unions, enums, typedefs and function types
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression
        /// written as one ('a|b', '^X')
        pattern: Option<String>,
        /// Also built-in, array and pointer types, and the loader's
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show types as C
    Get {
        /// Type names
        #[arg(value_name = "TYPE", required = true, num_args = 1..)]
        names: Vec<String>,
    },
    /// Create types from C, replacing those of the same name
    Create {
        /// C declarations; - reads them from stdin, as no C and no -F does
        #[arg(value_name = "C")]
        definition: Option<String>,
        /// A C header (-: stdin)
        #[arg(short = 'F', long, value_name = "FILE", conflicts_with = "definition")]
        file: Option<PathBuf>,
    },
    /// Delete types
    Rm {
        /// Type names
        #[arg(value_name = "TYPE", required = true, num_args = 1..)]
        names: Vec<String>,
    },
    /// Set or remove the member at an offset of a structure
    Field {
        /// A structure's name
        #[arg(value_name = "STRUCT")]
        ty: String,
        /// Its byte offset: 0x550
        #[arg(value_name = "OFFSET", value_parser = size)]
        offset: usize,
        /// The member's name
        #[arg(value_name = "NAME", required_unless_present = "rm")]
        name: Option<String>,
        /// A C type: "Ring *"
        #[arg(value_name = "TYPE", required_unless_present = "rm")]
        field_type: Option<String>,
        /// Remove the member there
        #[arg(long, conflicts_with_all = ["name", "field_type"])]
        rm: bool,
    },
    /// Set a function's prototype, or the type of data
    Apply {
        /// An address or a function (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// A type ("Foo", "uint[4]") or a prototype ("int f(char *s)", "int __stdcall f(int n)")
        #[arg(value_name = "TYPE")]
        ty: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum LvarCmd {
    /// List a function's variables and arguments, as dec names them
    #[command(mut_arg("limit", uncapped))]
    Ls {
        /// A function (gd help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Rename a variable
    Rename {
        /// A function (gd help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// A variable or argument as dec names it, aN for the Nth argument,
        /// or where it is (EAX:4@+0x18)
        #[arg(value_name = "VAR")]
        var: String,
        /// Its new name
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Set a variable's type
    Retype {
        /// A function (gd help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// A variable or argument as dec names it, aN for the Nth argument,
        /// or where it is (EAX:4@+0x18)
        #[arg(value_name = "VAR")]
        var: String,
        /// A C type: "Foo *"
        #[arg(value_name = "TYPE")]
        ty: String,
    },
    /// Comment a variable, beside its declaration in dec
    Cmt {
        /// A function (gd help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// A variable or argument as dec names it, aN for the Nth argument,
        /// or where it is (EAX:4@+0x18)
        #[arg(value_name = "VAR")]
        var: String,
        /// The comment; '' removes the one there is
        #[arg(value_name = "TEXT")]
        text: String,
    },
}

/// Comment kinds, as `--kind` takes them.
pub(super) const COMMENT_KINDS: [&str; 5] = ["line", "repeatable", "func", "dec", "post"];

#[derive(Subcommand, Debug)]
pub enum CmtCmd {
    /// List comments
    Ls {
        /// Part of the text, any case
        pattern: Option<String>,
        /// The loader's too: on ELF headers and tables, unwind info; and
        /// the source line of each of Linux's `WARN`s and `BUG`s
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Set the comment at ADDR
    Set {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// The comment
        #[arg(value_name = "TEXT")]
        text: String,
        /// line (default), repeatable, func (above the function), dec
        /// (above the line, in the decompiled C too), post
        #[arg(long, value_name = "KIND", value_parser = COMMENT_KINDS, hide_possible_values = true)]
        kind: Option<String>,
    },
    /// Remove the comments at ADDR
    Rm {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// Only this kind: line, repeatable, func, dec or post
        #[arg(long, value_name = "KIND", value_parser = COMMENT_KINDS, hide_possible_values = true)]
        kind: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum TagCmd {
    /// Tag a function, or any address
    Add {
        /// An address or a function (gd help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// One word each: decoded, todo, hw.power
        #[arg(value_name = "TAG", required = true, num_args = 1..)]
        tags: Vec<String>,
    },
    /// Remove the tags at an address (no TAG: all of them)
    Rm {
        /// An address or a function (gd help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// The tags to remove
        #[arg(value_name = "TAG")]
        tags: Vec<String>,
    },
    /// List tagged addresses; TAG: those with it
    Ls {
        /// A tag
        #[arg(value_name = "TAG")]
        tag: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum PatchCmd {
    /// Write bytes at ADDR
    Bytes {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// Hex bytes, spaces optional: "1f 20 03 d5"
        #[arg(value_name = "HEX")]
        hex: String,
    },
    /// Replace N instructions from ADDR with NOPs
    Nop {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// Instructions
        #[arg(short = 'n', value_name = "N", default_value_t = 1)]
        num: usize,
    },
    /// Assemble instructions at ADDR, NOPs after: "mov w0,#0x1; ret"
    Asm {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// Instructions in the listing's syntax, `;` between them
        #[arg(value_name = "INSN")]
        asm: String,
    },
    /// List the patched ranges
    Ls {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Revert the patched range holding ADDR, or LEN bytes from it
    Rm {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// Bytes [default: the whole patched range]
        #[arg(value_name = "LEN", value_parser = size)]
        len: Option<usize>,
    },
    /// Write the imported binary, patches applied, to FILE
    Export {
        /// The file to write
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Write over FILE if it exists (never over the imported binary)
        #[arg(long)]
        force: bool,
    },
}
