//! Flags as other tools have them: what they mean here, or what to use.

use super::commands::verb_for_flag;
use crate::cli::command;

/// Where in `argv` an unknown `-i` or `--ignore-case` is, on a command
/// whose matching ignores case (its help says so).
pub(super) fn case_flag(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<usize> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::UnknownArgument {
        return None;
    }
    let Some(ContextValue::String(flag)) = e.get(ContextKind::InvalidArg) else {
        return None;
    };
    if flag != "-i" && flag != "--ignore-case" {
        return None;
    }
    let root = command();
    let (_, cmd) = command_at(&root, argv);
    if !ignores_case(cmd) {
        return None;
    }
    argv.iter().position(|a| a == flag.as_str())
}

/// Where in `argv` a `--count` taking a number is, on `dis`: the
/// instructions to print (it takes one address, so the number is no
/// second one).
pub(super) fn dis_count(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<usize> {
    if e.kind() != clap::error::ErrorKind::UnknownArgument
        || command_at(&command(), argv).0 != ["dis"]
    {
        return None;
    }
    argv.windows(2)
        .position(|w| w[0] == "--count" && w[1].to_string_lossy().parse::<u64>().is_ok())
}

/// Where in `argv` a `--size` or `--len` before a number is, on `mem
/// read`: SIZE is positional, and the number is it. So is `-n`'s, which
/// counts values, without the `--as TYPE` that says which.
pub(super) fn size_flag(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<usize> {
    use clap::error::ErrorKind::{MissingRequiredArgument, UnknownArgument};
    let bytes = e.kind() == MissingRequiredArgument
        && !argv.iter().any(|a| a.to_string_lossy().starts_with("--as"));
    if !(bytes || e.kind() == UnknownArgument) || command_at(&command(), argv).0 != ["mem", "read"]
    {
        return None;
    }
    argv.windows(2).position(|w| {
        (w[0] == "--size" || w[0] == "--len" || bytes && w[0] == "-n")
            && w[1]
                .to_string_lossy()
                .starts_with(|c: char| c.is_ascii_digit())
    })
}

/// `a` is an option of `cmd` (or of all of them) whose value is the next
/// word (`-d DB`).
pub(super) fn takes_next(root: &clap::Command, cmd: &clap::Command, a: &str) -> bool {
    let named = |x: &&clap::Arg| match a.strip_prefix("--") {
        Some(long) => x.get_long() == Some(long),
        None => a.len() == 2 && x.get_short() == a.chars().nth(1),
    };
    cmd.get_arguments()
        .chain(root.get_arguments())
        .find(named)
        .is_some_and(|x| x.get_action().takes_values())
}

/// The subcommand `argv` names, and its path (`["find", "str"]`): the
/// words before the first that is neither one nor an option.
pub(super) fn command_at<'a>(
    root: &'a clap::Command,
    argv: &[std::ffi::OsString],
) -> (Vec<&'a str>, &'a clap::Command) {
    let mut path = Vec::new();
    let mut cmd = root;
    let mut words = argv.iter().skip(1).map(|a| a.to_string_lossy());
    while let Some(a) = words.next() {
        if a.starts_with('-') {
            if takes_next(root, cmd, &a) {
                words.next(); // a database may be named as a command is
            }
        } else if let Some(sub) = cmd.find_subcommand(a.as_ref()) {
            path.push(sub.get_name());
            cmd = sub;
        } else {
            break;
        }
    }
    (path, cmd)
}

/// Flags people reach for that a command doesn't take: (command, flag,
/// what to do instead).
pub(super) const FLAG_TIPS: &[(&str, &str, &str)] = &[
    ("xref to", "--depth", "`gd cg callers FUNC --depth N`"),
    (
        "dec",
        "-f",
        "C has no rows: `gd fn mem FUNC -f EXPR` filters its loads and stores",
    ),
    ("mem read", "--file", "--file-bytes: the input file's bytes"),
    (
        "patch export",
        "--out",
        "the file is positional: `gd patch export FILE`",
    ),
    (
        "dis",
        "--lines",
        "-n N: N instructions from ADDR; -C N: N before and after it; --end ADDR: up to it",
    ),
    (
        "dis",
        "--around",
        "-C N: N instructions on each side of ADDR",
    ),
    (
        "dis",
        "-A",
        "-n N: N instructions from ADDR; -C N: N on each side",
    ),
    ("dis", "-B", "-C N: N instructions on each side of ADDR"),
    (
        "dis",
        "--from",
        "ADDR is where it starts: `gd dis ADDR --end ADDR`",
    ),
    (
        "dis",
        "--start",
        "ADDR is where it starts: `gd dis ADDR --end ADDR`",
    ),
    ("dis", "--to", "--end ADDR: up to it, inclusive"),
    (
        "dis",
        "--size",
        "-n N: N instructions from ADDR; --end ADDR: up to it, inclusive",
    ),
    (
        "dis",
        "--len",
        "-n N: N instructions from ADDR; --end ADDR: up to it, inclusive",
    ),
    (
        "fn ls",
        "--grep",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "fn ls",
        "--regex",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    ("fn ls", "--tag", "`gd tag ls TAG`: the functions with it"),
    (
        "sym ls",
        "--grep",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "sym ls",
        "--regex",
        "PATTERN is part of the name, or a regular expression: no flag for it",
    ),
    (
        "str ls",
        "--grep",
        "PATTERN is part of the text, or a regular expression: no flag for it",
    ),
    (
        "str ls",
        "--regex",
        "PATTERN is part of the text, or a regular expression: no flag for it",
    ),
    (
        "find str",
        "--regex",
        "a regular expression over the defined strings: `gd str ls -f 'value =~ RE'`",
    ),
    ("str", "-i", "`gd str ls TEXT` (any case)"),
    (
        "find str",
        "--encoding",
        "8 bits, UTF-16 and UTF-32 are all looked in: -f 'encoding = utf-16' keeps one",
    ),
    (
        "find str",
        "--wide",
        "8 bits, UTF-16 and UTF-32 are all looked in: -f 'encoding = utf-16' keeps one",
    ),
    (
        "find bytes",
        "--mask",
        "?? is any byte, 4? and ?4 any half: `gd find bytes '48 8? ?? 05'`",
    ),
    (
        "find const",
        "--kind",
        "-f 'kind = data' searches those places alone",
    ),
    ("fn create", "--name", "`gd sym rename ADDR NAME` names it"),
    ("fn create", "--size", "--end ADDR: its last address"),
    (
        "mem read",
        "--size",
        "SIZE is positional: `gd mem read ADDR SIZE` (bytes)",
    ),
    (
        "mem read",
        "--len",
        "SIZE is positional: `gd mem read ADDR SIZE` (bytes)",
    ),
    (
        "mem read",
        "--length",
        "SIZE is positional: `gd mem read ADDR SIZE` (bytes)",
    ),
    (
        "mem read",
        "--bytes",
        "SIZE is positional: `gd mem read ADDR SIZE` (bytes)",
    ),
    (
        "mem read",
        "--type",
        "--as TYPE: `gd mem read ADDR --as u32 -n 4`",
    ),
    (
        "java",
        "-c",
        "the code is the argument: `gd java 'CODE'`; or `gd java -F FILE`, `gd java -` (stdin)",
    ),
    (
        "java",
        "-e",
        "the code is the argument: `gd java 'CODE'`; or `gd java -F FILE`, `gd java -` (stdin)",
    ),
];

/// `--count N`: a count is of rows, and takes no number; what N was for.
fn count_tip(at: &str, n: &str) -> String {
    match at {
        "dis" => format!("-n {n}: {n} instructions (--count counts rows)"),
        "mem read" => format!("-n {n} with --as: {n} values; SIZE: bytes (--count counts rows)"),
        _ => format!("--limit {n}: {n} rows (--count counts them)"),
    }
}

/// `cmd` matches text in any case (an argument's help says so).
pub(super) fn ignores_case(cmd: &clap::Command) -> bool {
    cmd.get_arguments().any(|a| {
        a.get_help()
            .is_some_and(|h| h.to_string().contains("any case"))
    })
}

/// The commands that take `flag`, when they are few.
pub(super) fn taking(root: &clap::Command, flag: &str) -> Vec<String> {
    fn walk(c: &clap::Command, path: &str, long: &str, out: &mut Vec<String>) {
        for s in c.get_subcommands().filter(|s| !s.is_hide_set()) {
            let path = format!(
                "{path}{}{}",
                if path.is_empty() { "" } else { " " },
                s.get_name()
            );
            if s.get_arguments().any(|a| a.get_long() == Some(long)) {
                out.push(path.clone());
            }
            walk(s, &path, long, out);
        }
    }
    let mut out = Vec::new();
    if let Some(long) = flag.strip_prefix("--") {
        walk(root, "", long, &mut out);
    }
    if out.len() > 4 { Vec::new() } else { out }
}

/// An unknown flag: clap's tip (pass it after `--`, or a similar flag)
/// fits few commands; say what the command takes instead.
pub(super) fn flag_tip(mut e: clap::Error, argv: &[std::ffi::OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::UnknownArgument {
        return e;
    }
    let Some(ContextValue::String(flag)) = e.get(ContextKind::InvalidArg).cloned() else {
        return e;
    };
    let flag = flag.split('=').next().unwrap_or_default().to_string();
    let root = command();
    let (path, cmd) = command_at(&root, argv);
    let at = path.join(" ");
    // `dis ADDR --count 30`: --count prints the row count, 30 is the stray word
    let after_count = flag.parse::<u64>().is_ok()
        && argv
            .windows(2)
            .any(|w| w[0] == "--count" && w[1].to_string_lossy() == flag);
    let tip = if after_count {
        Some(count_tip(&at, &flag))
    } else if let Some(line) = verb_for_flag(cmd, &path, &flag, argv) {
        Some(line)
    } else if at == "dis" && !flag.starts_with('-') {
        // `dis ADDR 30`, `dis ADDR END`: dis takes one address
        Some(if flag.parse::<u64>().is_ok() {
            format!("-n {flag}: {flag} instructions from ADDR; --end ADDR: up to an address")
        } else {
            format!("--end {flag}: up to it; -n N: N instructions from ADDR")
        })
    } else if at == "diff prog" && !flag.starts_with('-') {
        Some(format!("--vs {flag}: the other build"))
    } else if !flag.starts_with('-') && cmd.get_positionals().next().is_none() && !at.is_empty() {
        // `close ga`: a program named where the command takes none
        Some(format!(
            "`gd -d {flag} {at}`: -d names the program (`gd ls` lists them)"
        ))
    } else {
        FLAG_TIPS
            .iter()
            .find(|(c, f, _)| *c == at && *f == flag)
            .map(|(_, _, t)| (*t).to_string())
    };
    let help = if at.is_empty() {
        "`gd --help` lists the commands and options".to_string()
    } else {
        format!("`gd {at} --help` lists what {at} takes")
    };
    let tip = match tip {
        Some(t) => {
            e.remove(ContextKind::SuggestedArg);
            t
        }
        None if e.get(ContextKind::SuggestedArg).is_some() => return e,
        None => match taking(&root, &flag)[..] {
            [] => help,
            ref all => format!("{flag} is for gd {}; {help}", all.join(", gd ")),
        },
    };
    e.insert(
        ContextKind::Suggested,
        ContextValue::StyledStrs(vec![tip.into()]),
    );
    e
}
