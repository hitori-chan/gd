//! Commands as other tools name them: the one of gd's that was meant.

use super::dash::{is_method, is_value};
use super::flags::takes_next;
use super::{as_given, words_of};
use crate::cli::command;

/// Words other tools use for a verb: a group's `get` (else `ls`) for
/// one of them, its `ls` for a search (`fn show F`: `fn get F`; `sym find
/// X`: `sym ls X`).
const ONE: &[&str] = &["show", "info", "describe", "view", "print", "cat"];

const MANY: &[&str] = &["find", "search", "list", "grep", "lookup", "query"];

/// Other tools' commands, and gd's for them: (group, word, instead;
/// `""` the top level). The rest of the line follows each.
pub(super) const ELSEWHERE: &[(&str, &str, &[&str])] = &[
    ("", "search", &["find str", "find c", "fn ls"]),
    ("", "grep", &["find str", "find c", "fn ls"]),
    ("", "strings", &["str ls"]),
    ("", "list", &["ls", "fn ls"]),
    ("", "func", &["fn"]),
    ("", "function", &["fn"]),
    ("", "functions", &["fn ls"]),
    ("", "symbol", &["sym"]),
    ("", "symbols", &["sym ls"]),
    ("", "imports", &["sym ls -f import"]),
    ("", "exports", &["sym ls -f export"]),
    ("", "types", &["type ls"]),
    ("", "struct", &["type"]),
    ("", "classes", &["class ls"]),
    ("", "comment", &["cmt set"]),
    ("", "comments", &["cmt ls"]),
    ("", "xrefs", &["xref"]),
    ("", "refs", &["xref"]),
    ("", "callers", &["cg callers"]),
    ("", "callees", &["cg callees"]),
    ("", "decompile", &["dec"]),
    ("", "decomp", &["dec"]),
    ("", "disasm", &["dis"]),
    ("", "disassemble", &["dis"]),
    ("", "read", &["mem read"]),
    ("", "x", &["mem read"]),
    ("", "hexdump", &["mem read"]),
    ("", "segments", &["mem map"]),
    ("", "sections", &["mem map"]),
    ("", "ps", &["status"]),
    ("", "import", &["open"]),
    ("", "load", &["open"]),
    ("", "rename", &["sym rename", "lvar rename"]),
    ("", "proto", &["type apply"]),
    ("", "prototype", &["type apply"]),
    ("", "signature", &["type apply"]),
    ("fn", "sig", &["type apply"]),
    ("fn", "signature", &["type apply"]),
    ("fn", "proto", &["type apply"]),
    ("fn", "prototype", &["type apply"]),
    ("fn", "type", &["type apply"]),
    ("fn", "make", &["fn create"]),
    ("fn", "add", &["fn create"]),
    ("fn", "new", &["fn create"]),
    ("fn", "define", &["fn create"]),
    ("fn", "noreturn", &["fn noret"]),
    ("fn", "rename", &["sym rename"]),
    ("fn", "decompile", &["dec"]),
    ("fn", "disasm", &["dis"]),
    ("find", "sym", &["sym ls"]),
    ("find", "symbol", &["sym ls"]),
    ("find", "fn", &["fn ls"]),
    ("find", "func", &["fn ls"]),
    ("find", "name", &["fn ls", "sym ls"]),
    ("find", "string", &["find str"]),
    ("find", "strings", &["find str"]),
    ("find", "imm", &["find const"]),
    ("find", "immediate", &["find const"]),
    ("find", "ins", &["find insn"]),
    ("find", "asm", &["find insn"]),
    ("find", "xref", &["xref to"]),
    ("sym", "get", &["addr"]),
    ("sym", "show", &["addr"]),
    ("sym", "info", &["addr"]),
    ("cfg", "show", &["cfg ls"]),
    ("mem", "dump", &["mem read"]),
    ("mem", "ls", &["mem map"]),
    ("mem", "list", &["mem map"]),
    ("str", "xref", &["xref to"]),
];

/// A group's verbs for a word none of its subcommands is: the word is
/// what they take (`xref ADDR`: `xref to ADDR`; `cg F`: either way).
pub(super) fn verbs(cmd: &clap::Command) -> Vec<&'static str> {
    if cmd.find_subcommand("callers").is_some() {
        return vec!["callers", "callees"];
    }
    ["get", "ls", "to", "read"]
        .into_iter()
        .filter(|v| {
            cmd.find_subcommand(v)
                .is_some_and(|s| s.get_positionals().next().is_some())
        })
        .take(1)
        .collect()
}

/// The command lines `words` (after `gd`) were for: a group given its
/// verb where the next word is none of its subcommands, `cg`'s chosen by
/// a `--callers` or `--callees` the line has.
pub(super) fn meant(root: &clap::Command, words: &[String]) -> Vec<String> {
    let mut cmd = root;
    let mut k = 0;
    while let Some(sub) = words.get(k).and_then(|w| cmd.find_subcommand(w)) {
        cmd = sub;
        k += 1;
    }
    let line = |w: &[String]| {
        let mut s = "gd".to_string();
        for x in w {
            s.push(' ');
            s.push_str(&crate::cmds::shell_word(x));
        }
        s
    };
    if !cmd.has_subcommands() || k == 0 {
        return vec![line(words)];
    }
    let group = words[..k].join(" ");
    let word = words.get(k).map(String::as_str);
    if let Some((_, _, instead)) = ELSEWHERE
        .iter()
        .find(|(g, w, _)| *g == group && Some(*w) == word)
    {
        // another tool's verb after another tool's group: `func make ADDR`
        return instead
            .iter()
            .map(|i| {
                let mut w: Vec<String> = i.split(' ').map(str::to_string).collect();
                w.extend(words[k + 1..].iter().cloned());
                line(&w)
            })
            .collect();
    }
    let mut vs = verbs(cmd);
    let flag = |v: &str| format!("--{v}");
    if let Some(v) = vs.iter().find(|v| words[k..].contains(&flag(v))) {
        vs = vec![*v];
    }
    vs.into_iter()
        .map(|v| {
            let mut w = words[..k].to_vec();
            w.push(v.to_string());
            w.extend(words[k..].iter().filter(|x| **x != flag(v)).cloned());
            line(&w)
        })
        .collect()
}

/// An unknown subcommand: gd's command for another tool's word (`gd
/// search X`: `gd find str X`, …), with the rest of the line. Under a
/// group, the error names the group's subcommands (`gd mem has: map,
/// read`), saving a `--help`, and, when the word is like none of them,
/// takes it for what the group's verb takes (`gd fn get main`, `gd str
/// ls fence`).
pub(super) fn name_subcommands(mut e: clap::Error, argv: &[std::ffi::OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::InvalidSubcommand {
        return e;
    }
    let root = command();
    let words: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let (mut cmd, mut path, mut unknown) = (&root, Vec::new(), None);
    // the options before the word, kept in the tips (`-d DB`)
    let mut opts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let a = &words[i];
        i += 1;
        if a == "--" {
            continue; // put there for a method's name (`values_last`)
        }
        if a.starts_with('-') && !is_value(a) {
            opts.push(a.clone());
            if takes_next(&root, cmd, a) && i < words.len() {
                opts.push(words[i].clone());
                i += 1;
            }
            continue;
        }
        let Some(sub) = cmd.find_subcommand(a) else {
            unknown = Some(i - 1);
            break;
        };
        path.push(sub.get_name());
        cmd = sub;
    }
    let group = path.join(" ");
    let mut tips: Vec<clap::builder::StyledStr> = Vec::new();
    if let Some(u) = unknown {
        let (word, rest) = (words[u].as_str(), &words[u + 1..]);
        let has = |v: &str| cmd.find_subcommand(v).is_some();
        let generic = if path.is_empty() {
            None
        } else if ONE.contains(&word) {
            ["get", "ls"].into_iter().find(|v| has(v))
        } else if MANY.contains(&word) && has("ls") {
            Some("ls")
        } else {
            None
        };
        let instead: Vec<String> =
            match ELSEWHERE.iter().find(|(g, w, _)| *g == group && *w == word) {
                // `ls` takes no pattern, and alone it is the plain reading
                Some(_) if group.is_empty() && word == "list" && rest.is_empty() => {
                    vec!["ls".to_string()]
                }
                Some((_, _, i)) => i.iter().map(|s| (*s).to_string()).collect(),
                None => generic
                    .map(|v| format!("{group} {v}"))
                    .into_iter()
                    .collect(),
            };
        if is_method(word) || word.starts_with("+[") {
            e.remove(ContextKind::SuggestedSubcommand); // no misspelt command
        }
        let similar = e.get(ContextKind::SuggestedSubcommand).is_some();
        if !instead.is_empty() {
            e.remove(ContextKind::SuggestedSubcommand);
            for i in instead {
                let mut w: Vec<String> = i.split(' ').map(str::to_string).collect();
                w.extend(rest.iter().cloned());
                tips.extend(meant(&root, &w).into_iter().map(Into::into));
            }
        } else if !similar && !path.is_empty() {
            let mut w: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            w.extend(words[u..].iter().cloned());
            if group == "find" {
                // `find WORD`: a name, or a text
                let of = |c: &&str| format!("gd {c} {}", crate::cmds::shell_word(word));
                tips.extend(
                    ["fn ls", "sym ls", "find str"]
                        .iter()
                        .map(of)
                        .map(Into::into),
                );
            } else if !verbs(cmd).is_empty() {
                // what the verb takes: `cmt ls` takes one word
                let runs = |t: &String| as_given(words_of(t)).is_ok();
                tips.extend(meant(&root, &w).into_iter().filter(runs).map(Into::into));
            }
        }
    }
    let tips: Vec<clap::builder::StyledStr> = tips
        .into_iter()
        .map(|t| with_options(&t.to_string(), &opts).into())
        .collect();
    let mut tips = tips;
    if path.is_empty() {
        if tips.is_empty() {
            return e; // the top level: `gd --help` is the menu
        }
    } else {
        let names: Vec<&str> = cmd
            .get_subcommands()
            .filter(|c| !c.is_hide_set())
            .map(clap::Command::get_name)
            .collect();
        tips.push(format!("gd {group} has: {}", names.join(", ")).into());
    }
    e.insert(ContextKind::Suggested, ContextValue::StyledStrs(tips));
    e
}

/// A tip's command line with the options typed before the subcommand
/// (`gd -d DB …`): followed as printed, it reaches the same database.
fn with_options(tip: &str, opts: &[String]) -> String {
    match tip.strip_prefix("gd ") {
        Some(rest) if !opts.is_empty() => {
            let opts: Vec<String> = opts.iter().map(|o| crate::cmds::shell_word(o)).collect();
            format!("gd {} {rest}", opts.join(" "))
        }
        _ => tip.to_string(),
    }
}

/// A group given a flag named as its verb, or one its `ls` takes (`xref
/// --to X`, `cg --callers F`, `fn -f EXPR`): the line with the verb.
pub(super) fn verb_for_flag(
    cmd: &clap::Command,
    path: &[&str],
    flag: &str,
    argv: &[std::ffi::OsString],
) -> Option<String> {
    if !cmd.has_subcommands() {
        return None;
    }
    let long = flag.strip_prefix("--");
    let (verb, drop) = match long.and_then(|l| cmd.find_subcommand(l)) {
        Some(sub) => (sub.get_name(), true),
        None => {
            let ls = cmd.find_subcommand("ls")?;
            let named = |a: &clap::Arg| match long {
                Some(l) => a.get_long() == Some(l),
                None => flag.len() == 2 && a.get_short() == flag.chars().nth(1),
            };
            if !ls.get_arguments().any(named) {
                return None;
            }
            ("ls", false)
        }
    };
    let words: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // the verb goes after the group's last word
    let (mut at, mut p) = (0, 0);
    for (i, w) in words.iter().enumerate() {
        if p < path.len() && w == path[p] {
            p += 1;
            at = i + 1;
        }
    }
    let mut out: Vec<String> = words[..at].to_vec();
    out.push(verb.to_string());
    out.extend(
        words[at..]
            .iter()
            .filter(|w| !(drop && w.as_str() == flag))
            .cloned(),
    );
    let mut line = "gd".to_string();
    for w in &out {
        line.push(' ');
        line.push_str(&crate::cmds::shell_word(w));
    }
    Some(line)
}
