//! Values that start with `-` and clap reads as flags: an Objective-C
//! instance method's name, `-[Store save:]`, and a negative number in hex,
//! `-0x10`.

use std::ffi::OsString;

use super::flags::takes_next;
use crate::cli::command;

/// An Objective-C instance method's name, alone or with an offset
/// (`-[Store save:]+0x10`), or the start of one.
pub(super) fn is_method(a: &str) -> bool {
    a.starts_with("-[")
}

/// A method, or a number in hex: no flag begins so.
pub(super) fn is_value(a: &str) -> bool {
    is_method(a) || a.starts_with("-0x") || a.starts_with("-0X")
}

/// `argv` with those where clap takes them as values: the options
/// first (one that is their value joined to it, `--at=-[Store
/// save:]`), then `--` and the positional values in their order. None
/// when there is none, when `--` already ends the options, or when
/// the command isn't one of gd's: clap's error says so.
pub(super) fn values_last(argv: &[OsString]) -> Option<Vec<OsString>> {
    if !argv.iter().skip(1).any(|a| is_value(&a.to_string_lossy()))
        || argv.iter().any(|a| a == "--")
    {
        return None;
    }
    let root = command();
    let mut cmd = &root;
    let (mut head, mut opts, mut values) = (vec![argv[0].clone()], Vec::new(), Vec::new());
    let mut it = argv.iter().skip(1);
    while let Some(a) = it.next() {
        let word = a.to_string_lossy();
        if word.starts_with('-') && word.len() > 1 && !is_value(&word) {
            let value = takes_next(&root, cmd, &word).then(|| it.next()).flatten();
            match value {
                Some(v) if is_value(&v.to_string_lossy()) => {
                    let mut joined = a.clone();
                    joined.push(if word.starts_with("--") { "=" } else { "" });
                    joined.push(v);
                    opts.push(joined);
                }
                Some(v) => opts.extend([a.clone(), v.clone()]),
                None => opts.push(a.clone()),
            }
        } else if let Some(sub) = cmd.find_subcommand(a) {
            cmd = sub;
            head.push(a.clone());
        } else if cmd.has_subcommands() {
            if !is_value(&word) {
                return None;
            }
            // `xref -[Store save:] …`: the verb left out, clap says
            head.extend(opts);
            head.extend(["--".into(), a.clone()]);
            head.extend(it.cloned());
            return Some(head);
        } else {
            values.push(a.clone());
        }
    }
    head.extend(opts);
    head.push("--".into());
    head.extend(values);
    Some(head)
}
