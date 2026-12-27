//! The options of the commands that read a program.

use super::query::{QueryOpts, size, uncapped};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args, Debug, Clone)]
pub struct DisArgs {
    /// An address, a function (its name or entry: all of it), or
    /// 0x1000..0x1040: as --end says
    #[arg(value_name = "ADDR")]
    pub target: String,
    /// Instructions [default: 20; a function: all of it]
    #[arg(short = 'n', value_name = "N")]
    pub num: Option<usize>,
    /// Up to this address, inclusive
    #[arg(long, value_name = "ADDR")]
    pub end: Option<String>,
    /// N instructions on each side of ADDR, > marking it; a function: N
    /// before, all of it, N after
    #[arg(short = 'C', long, value_name = "N")]
    pub context: Option<usize>,
    #[command(flatten)]
    pub q: QueryOpts,
}

#[derive(Args, Debug, Clone)]
pub struct DecArgs {
    /// Functions (gd help targets; - reads them from stdin, a line each)
    /// [default with --at: the one holding ADDR]
    #[arg(value_name = "FUNC", required_unless_present = "at")]
    pub targets: Vec<String>,
    /// Only lines A to B, numbered (1-based, inclusive; A: to the end)
    #[arg(long, value_name = "A:B")]
    pub lines: Option<String>,
    /// Only lines matching RE, numbered, any case
    #[arg(long, value_name = "RE")]
    pub grep: Option<String>,
    /// The statement holding ADDR, marked >, and the lines around it,
    /// numbered
    #[arg(long, value_name = "ADDR")]
    pub at: Option<String>,
    /// A switch's case N (0x40, 64, a character, an enum's member,
    /// default) and the lines its gotos go to, numbered
    #[arg(long, value_name = "N", allow_hyphen_values = true,
          conflicts_with_all = ["lines", "grep", "at", "context"])]
    pub case: Option<String>,
    /// Lines around --grep matches or --at [default: 0; --at: 3]
    #[arg(short = 'C', long, value_name = "N")]
    pub context: Option<usize>,
    /// Each line's address in front of it
    #[arg(long)]
    pub addr: bool,
    /// Without the local variables' declarations (`gd lvar ls F` lists
    /// them)
    #[arg(long)]
    pub no_locals: bool,
    /// Every line as Ghidra prints it (and as lines are numbered): each
    /// local's declaration on its own, not a line per type
    #[arg(long, conflicts_with = "no_locals")]
    pub raw: bool,
    /// Write the C to FILE instead of stdout; to DIR/, one FILE per
    /// function
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum FnCmd {
    /// List functions
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression
        /// written as one ('a|b', '^X')
        pattern: Option<String>,
        /// From this address
        #[arg(long, value_name = "ADDR")]
        start: Option<String>,
        /// Up to this address
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show one function: signature, calling convention, parameters, xrefs
    Get {
        /// A function (gd help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Fields to keep, in order; -a,b drops instead
        #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
        fields: Option<String>,
    },
    /// List code no function holds: what analysis may have missed
    Gaps {
        /// The functions' exception handlers too, marked `handler`
        #[arg(long)]
        handlers: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List a function's loads and stores: kind, size, base, offset, field,
    /// expr, value, use, cond
    #[command(mut_arg("limit", uncapped))]
    Mem {
        /// Functions (gd help targets; - reads them from stdin, a line each)
        #[arg(value_name = "FUNC", required = true)]
        targets: Vec<String>,
        /// What the functions it calls do too, N calls deep
        #[arg(long, value_name = "N")]
        depth: Option<usize>,
        /// Each call of ACCESSOR as a row, with its arguments (repeatable)
        #[arg(long, value_name = "ACCESSOR")]
        via: Vec<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Make a function at each ADDR
    Create {
        /// Their entry points; -: the first word of each line of stdin
        #[arg(value_name = "ADDR", required = true)]
        targets: Vec<String>,
        /// One's last address [default: Ghidra finds the end]
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
    },
    /// Delete a function (its code stays)
    Rm {
        /// A function, or an address in it
        #[arg(value_name = "FUNC")]
        target: String,
    },
    /// Say that a function never returns: its callers' code ends at the call
    Noret {
        /// A function, or an import
        #[arg(value_name = "FUNC")]
        target: String,
        /// Say that it does return
        #[arg(long)]
        off: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum XrefCmd {
    /// List references to ADDR: calls, jumps, data
    To {
        /// An address or a name (gd help targets); a structure's member
        /// (Conn.state) or memory as dec prints it ('*(g + 0x7a8)',
        /// 'g[$k]', '*($p + 0x280)'): its reads and writes
        #[arg(value_name = "ADDR")]
        target: String,
        /// The references program OTHER makes to it: a kext's calls of the
        /// kernel's function (an alias, NAME or PROJECT:NAME, as -d takes)
        #[arg(long = "in", value_name = "OTHER")]
        in_: Option<String>,
        /// Also the file's own metadata (ELF headers, unwind tables), and
        /// accesses that an index may bring to that memory
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List references from ADDR, or from all of a function
    From {
        /// An instruction's address, or a function (its name or entry)
        #[arg(value_name = "ADDR")]
        target: String,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum CgCmd {
    /// Show the functions calling FUNC, with the call sites
    Callers {
        /// A function, a method no function has (pure virtual), a vtable slot (Class::vtable+0x10) or an Objective-C selector (save:)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Levels [default: 1]
        #[arg(long, value_name = "N")]
        depth: Option<usize>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show the functions FUNC calls, with the call sites
    Callees {
        /// A function (gd help targets)
        #[arg(value_name = "FUNC")]
        target: String,
        /// Levels [default: 1]
        #[arg(long, value_name = "N")]
        depth: Option<usize>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Print the whole call graph as Graphviz DOT (-o json: nodes and edges)
    Dot {
        /// At most N functions
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ClassCmd {
    /// List classes: from RTTI, vtable symbols, IOKit, Objective-C metadata
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression
        /// written as one ('a|b', '^X')
        pattern: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Show a class: bases, size, vtable, derived classes
    Get {
        /// A class name
        #[arg(value_name = "CLASS")]
        class: String,
        /// Fields to keep, in order; -a,b drops instead
        #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
        fields: Option<String>,
    },
    /// List the members a class's methods read and write
    #[command(mut_arg("limit", uncapped))]
    Fields {
        /// A class name
        #[arg(value_name = "CLASS")]
        class: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List the external methods of IOKit user clients: selector, handler, checks
    External {
        /// Part of the user client's name, any case
        pattern: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List a class's vtable slots, or selectors, and what each holds
    #[command(mut_arg("limit", uncapped))]
    Slots {
        /// A class name
        #[arg(value_name = "CLASS")]
        class: String,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum MemCmd {
    /// List memory blocks
    #[command(mut_arg("limit", uncapped))]
    Map {
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Read bytes as a hexdump, or as values of a type
    #[command(mut_arg("limit", uncapped))]
    Read {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        address: String,
        /// Bytes to dump [default: 64]; with --as, bytes to read as values
        #[arg(value_parser = size)]
        size: Option<usize>,
        /// u8…u64, i8…i64, f32, f64, ptr, a type (field by field), T[N], or
        /// a layout: 'struct { u32 n; char name[56]; void *fn; }'
        #[arg(long = "as", value_name = "TYPE")]
        as_: Option<String>,
        /// Values to read with --as [default: 1, or what SIZE holds]; of a
        /// structure, one row each
        #[arg(short = 'n', value_name = "N", value_parser = size, requires = "as_", conflicts_with = "size")]
        num: Option<usize>,
        /// --as: name the pointers that leave this program in OTHER (an
        /// alias, NAME or PROJECT:NAME, as -d takes)
        #[arg(long = "in", value_name = "OTHER", requires = "as_")]
        in_: Option<String>,
        /// The input file's bytes at ADDR, not the program's
        #[arg(long)]
        file_bytes: bool,
        /// ADDR is an offset in the input file (0x… or decimal)
        #[arg(long)]
        file_offset: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// List defined data and their values
    Data {
        /// From this address
        #[arg(long, value_name = "ADDR")]
        start: Option<String>,
        /// Up to this address
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
        /// One row per array element or structure field (path, value,
        /// target)
        #[arg(long)]
        expand: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum SymCmd {
    /// List symbols: labels, imports (import), exports (export)
    Ls {
        /// Part of the name, any case (* is any text), or a regular expression
        /// written as one ('a|b', '^X')
        pattern: Option<String>,
        /// Also the names Ghidra makes up (DAT_…, LAB_…)
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Name ADDR: a function, a global or a label
    Rename {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        target: String,
        /// The new name
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Remove the name at ADDR (Ghidra's comes back: FUN_…)
    Rm {
        /// An address or name (gd help targets)
        #[arg(value_name = "ADDR")]
        target: String,
    },
    /// Name what this program uses in other images (a kext's calls into the
    /// kernel, a library's into others) as OTHER does
    Copy {
        /// A kernelcache or dyld shared cache file, or a program: an alias,
        /// NAME or PROJECT:NAME, as -d takes
        #[arg(value_name = "OTHER")]
        other: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum StrCmd {
    /// List defined strings
    Ls {
        /// Part of the text, any case
        pattern: Option<String>,
        /// Also strings in file metadata: section names, .dynstr,
        /// .comment, .eh_frame
        #[arg(long)]
        all: bool,
        /// Each one's references too (up to 16)
        #[arg(long)]
        refs: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
}

#[derive(Subcommand, Debug)]
pub enum FindCmd {
    /// Find text: defined strings, then raw memory
    Str {
        /// The text, any case (8-bit, UTF-16 and UTF-32)
        #[arg(value_name = "TEXT")]
        pattern: String,
        /// Each hit's references too (up to 16)
        #[arg(long)]
        refs: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find a byte pattern: "e8 ?? ?? ?? ??"
    Bytes {
        /// Hex bytes, spaces optional; ?? matches any byte, 4? or ?4 half
        #[arg(value_name = "HEX")]
        hex: String,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find a constant: operands, values built in registers, data
    Const {
        /// The value: 0x85930c04, 1234, -8, -0x1000
        #[arg(value_name = "VALUE", allow_negative_numbers = true)]
        value: String,
        /// Bytes it has in data: 1, 2, 4 or 8 [default: 4, or 8 when it
        /// needs them]
        #[arg(long, value_name = "N")]
        size: Option<usize>,
        /// Its two 32-bit halves, each on its own
        #[arg(long, conflicts_with = "size")]
        halves: bool,
        /// Without the references into data hits (faster)
        #[arg(long)]
        no_refs: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find instructions whose text contains PATTERN
    Insn {
        /// Part of an instruction as dis prints it, any case and spacing
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// PATTERN is a regular expression
        #[arg(long)]
        regex: bool,
        /// From this address
        #[arg(long, value_name = "ADDR")]
        start: Option<String>,
        /// Up to this address
        #[arg(long, value_name = "ADDR")]
        end: Option<String>,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find the reads and writes of an ARM64 system register
    Sysreg {
        /// Its name, a PSTATE field's (PAN), or its encoding
        /// (S3_5_C15_C6_2)
        #[arg(value_name = "REG")]
        reg: String,
        /// Reads alone (MRS)
        #[arg(long)]
        read: bool,
        /// Writes alone (MSR)
        #[arg(long, conflicts_with = "read")]
        write: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find the calls of FUNC: direct, through stubs, virtual, messages
    Calls {
        /// A function, a method no function has (pure virtual: the calls of
        /// its overrides), a vtable slot (Class::vtable+0x10) or an
        /// Objective-C selector (save:)
        #[arg(value_name = "FUNC")]
        target: String,
        /// What each call passes: arg0, arg1, … (decompiles the callers)
        #[arg(long)]
        args: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find lines of every function's decompiled C
    C {
        /// Part of a line as dec prints it, any case
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// PATTERN is a regular expression
        #[arg(long)]
        regex: bool,
        #[command(flatten)]
        q: QueryOpts,
    },
    /// Find crypto and checksum constants, and functions named for crypto
    Crypto {
        #[command(flatten)]
        q: QueryOpts,
    },
}
