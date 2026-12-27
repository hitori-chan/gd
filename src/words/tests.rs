use super::commands::ELSEWHERE;
use super::flags::FLAG_TIPS;
use super::*;
use crate::cli::{Commands, FindCmd, argv};

#[test]
fn another_tools_word_for_a_read_runs_it() {
    for (line, runs) in [
        ("decompile main", "dec main"),
        ("-d x disasm main -n 8", "-d x dis main -n 8"),
        ("fn list foo", "fn ls foo"),
        ("find imm 0x10", "find const 0x10"),
        ("find fn foo", "fn ls foo"),
        ("class show X", "class get X"),
        ("fn get_ main", ""),
        ("mem read 0x10 --size 4", "mem read 0x10 4"),
        ("mem read --size 4 0x10", "mem read 0x10 4"),
        (
            "mem read --len 0x4 -d x 0x10 --file-bytes",
            "mem read 0x10 0x4 -d x --file-bytes",
        ),
        ("mem read --size 4 0x10 8", ""),
        // `-n` counts values: bytes, where no `--as` says which
        ("mem read 0x10 -n 0x80", "mem read 0x10 0x80"),
        ("mem 0x10 -n 0x80", "mem read 0x10 0x80"),
        ("mem read 0x10 8 -n 4", ""),
        ("sym get foo --fields kind", "addr foo --fields kind"),
        ("cfg show", "cfg ls"),
        // a write, or one of several: said, not run
        ("fn make 0x10", ""),
        // a database named as a command is
        ("-d ls func rm main", ""),
        ("-d find symbol rename a b", ""),
        ("-d ls decompile main", "-d ls dec main"),
        ("search foo", ""),
        ("rename a b", ""),
        ("fn rename a b", ""),
        ("list", "ls"),
        ("-d x list", "-d x ls"),
        ("list foo", ""),
    ] {
        let got = try_parse_from(argv(line));
        if runs.is_empty() {
            assert!(got.is_err(), "{line}");
        } else {
            let want = as_given(argv(runs)).unwrap();
            assert_eq!(format!("{:?}", got.unwrap()), format!("{want:?}"), "{line}");
        }
    }
    let help = try_parse_from(argv("fn list --help")).unwrap_err();
    assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
    assert!(help.to_string().contains("gd fn ls"), "{help}");
}

#[test]
fn parse_errors_say_what_was_meant() {
    // (the command line, what its error says, what it doesn't)
    for (line, has, not) in [
        ("mem dump", "gd mem has: map, read, data", None),
        ("-d x fn main", "gd -d x fn get main", None),
        (
            "--timeout 9 -d 'a b' decompile f",
            "gd --timeout 9 -d 'a b' dec f",
            None,
        ),
        // a group without get: the word is a pattern
        ("str fence", "gd str ls fence", None),
        // xref's: an address
        (
            "xref 0xfffffe0007066baf",
            "gd xref to 0xfffffe0007066baf",
            None,
        ),
        ("xref form main", "'from'", Some("xref to")),
        ("fn rm main --bogus", "gd fn rm --help", None),
        ("--bogus", "`gd --help` lists the commands", None),
        // a group whose `ls` takes no word
        (
            "patch main",
            "unrecognized subcommand",
            Some("patch ls main"),
        ),
        ("proj foo", "unrecognized subcommand", Some("proj ls foo")),
        // a number after --count: what the number was for (dis's
        // instructions are read so, unless -n says it too)
        ("dis main -n 5 --count 30", "-n 30: 30 instructions", None),
        ("xref to main --count 5", "--limit 5", None),
        // a tip of gd's replaces clap's similar flag
        (
            "dis main --lines 5",
            "-n N: N instructions",
            Some("--limit"),
        ),
        ("fn ls --grep x", "or a regular expression: no flag", None),
        // another tool's word for a verb: the group's, the rest kept
        (
            "fn show main --fields name",
            "gd fn get main --fields name",
            Some("get show"),
        ),
        ("fn info 'a b'", "gd fn get 'a b'", None),
        ("sym find foo", "gd sym ls foo", Some("gd addr")),
        ("dec main -f 'kind = store'", "gd fn mem FUNC -f", None),
        ("diff prog old", "--vs old: the other build", Some("-d")),
        ("mem read 0x10 --file", "--file-bytes: the input", None),
        ("fn list", "gd fn ls", Some("similar")),
        (
            "-d x find enable",
            "gd -d x fn ls enable\n  tip: gd -d x sym ls enable\n  tip: gd -d x find str enable",
            None,
        ),
        (
            "cg 0x10",
            "gd cg callers 0x10\n  tip: gd cg callees 0x10",
            None,
        ),
        (
            "cg main --callees",
            "gd cg callees main",
            Some("cg callers"),
        ),
        ("mem 0xfff -n 0x80", "gd mem read 0xfff -n 0x80", None),
        ("mem ls", "gd mem map", None),
        // a group's verb as a flag; a flag its ls takes
        ("-d x xref --to 0x10", "gd -d x xref to 0x10", None),
        ("cg --callees main", "gd cg callees main", None),
        ("fn -f 'size > 9'", "gd fn ls -f 'size > 9'", None),
        ("find sym enable", "gd sym ls enable", None),
        ("str xref 0x10", "gd xref to 0x10", None),
        // another tool's command: gd's
        (
            "search foo",
            "gd find str foo\n  tip: gd find c foo\n  tip: gd fn ls foo",
            Some("patch"),
        ),
        ("grep -d x 'a|b'", "gd find str -d x 'a|b'", None),
        ("strings", "gd str ls", None),
        ("list foo", "gd ls foo\n  tip: gd fn ls foo", Some("dis")),
        ("func 0x15A664", "gd fn get 0x15A664", None),
        ("func make 0x10", "gd fn create 0x10", Some("fn get")),
        ("fn make 0x10", "gd fn create 0x10", Some("fn get")),
        ("fn add 0x10", "gd fn create 0x10", None),
        ("cmt main x", "gd cmt has: ls, set, rm", Some("cmt ls main")),
        (
            "dis main --size 5",
            "-n N: N instructions",
            Some("find const"),
        ),
        ("fn noreturn die", "gd fn noret die", None),
        ("xrefs to 0x21", "gd xref to 0x21", Some("to to")),
        ("xrefs 0x21", "gd xref to 0x21", None),
        ("decompile 0x10", "gd dec 0x10", Some("similar")),
        // gdb's examine
        ("x 0x10 0x60", "gd mem read 0x10 0x60", Some("xref")),
        // dis takes one address
        ("dis main 30", "-n 30: 30 instructions from ADDR", None),
        ("dis 0x10 0x20", "--end 0x20: up to it", None),
        ("mem read 0x10 --len=16", "SIZE is positional", None),
        (
            "rename a b",
            "gd sym rename a b\n  tip: gd lvar rename a b",
            None,
        ),
        ("fn rename a b", "gd sym rename a b", None),
        // a flag of another command's
        (
            "fn rm main --halves",
            "--halves is for gd find const;",
            None,
        ),
        ("find str x --wide", "-f 'encoding = utf-16'", None),
        (
            "dis 0x10 --from 0x10 --to 0x20",
            "gd dis ADDR --end ADDR",
            Some("--format"),
        ),
    ] {
        let e = as_given(argv(line)).unwrap_err().to_string();
        assert!(
            e.contains(has) && not.is_none_or(|n| !e.contains(n)),
            "{line}: {e}"
        );
    }
    // every tip is for a command gd has, and a flag it lacks
    for (c, f, _) in FLAG_TIPS {
        let mut cmd = command();
        for w in c.split(' ') {
            cmd = cmd.find_subcommand(w).cloned().unwrap();
        }
        assert!(
            !cmd.get_arguments().any(|a| {
                a.get_long().is_some_and(|l| format!("--{l}") == *f)
                    || a.get_short().is_some_and(|s| format!("-{s}") == *f)
            }),
            "{c} takes {f}"
        );
    }
    // every other tool's word is none of the group's, and names gd's commands
    let root = command();
    let walk = |path: &str| {
        let mut c = &root;
        let words = path.split(' ').take_while(|w| !w.starts_with('-'));
        for w in words.filter(|w| !w.is_empty()) {
            c = c
                .find_subcommand(w)
                .unwrap_or_else(|| panic!("{path}: no {w}"));
        }
        c
    };
    for (g, w, instead) in ELSEWHERE {
        assert!(walk(g).find_subcommand(w).is_none(), "{g} {w} is a command");
        for i in *instead {
            walk(i);
        }
    }
    let c = try_parse_from(argv("fn ls -d kext -o json")).unwrap();
    assert!(
        c.db.as_deref() == Some("kext") && c.format.is_some(),
        "globals after the command"
    );
}

#[test]
fn case_flag_where_matching_ignores_case() {
    // grep's -i: nothing to change where every match ignores case
    for line in [
        "find str -i timeout",
        "fn ls -i tvm",
        "sym ls occupan --ignore-case",
        "find insn -i 'msr '",
        "dec main --grep x -i",
    ] {
        assert!(try_parse_from(argv(line)).is_ok(), "{line}");
    }
    let Commands::Find {
        cmd: FindCmd::Str { pattern, .. },
    } = try_parse_from(argv("find str -i odts")).unwrap().command
    else {
        panic!("not find str");
    };
    assert_eq!(pattern, "odts");
    // elsewhere it is still unknown
    let e = try_parse_from(argv("xref to main -i"))
        .unwrap_err()
        .to_string();
    assert!(e.contains("unexpected argument '-i'"), "{e}");
    // dis's --count N: N instructions; --count alone still counts the rows
    for (line, n, count) in [
        ("dis 0x4df00 --count 40", Some(40), false),
        ("-d fw dis --count 16 0x4df00", Some(16), false),
        ("dis main --count", None, true),
    ] {
        let Commands::Dis(d) = try_parse_from(argv(line)).unwrap().command else {
            panic!("not dis: {line}");
        };
        assert_eq!((d.num, d.q.count), (n, count), "{line}");
    }
}

#[test]
fn a_program_named_where_none_is_taken() {
    // `gd close fw`, the name `gd ls` printed: -d names it
    for (line, tip) in [
        ("close fw", "`gd -d fw close`: -d names the program"),
        ("save fw", "`gd -d fw save`: -d names the program"),
    ] {
        let e = try_parse_from(argv(line)).unwrap_err().to_string();
        assert!(e.contains(tip), "{line}: {e}");
    }
    // a command taking a word of its own keeps clap's message
    let e = try_parse_from(argv("dis main 30")).unwrap_err().to_string();
    assert!(!e.contains("-d names"), "{e}");
}

#[test]
fn a_negative_number_is_no_flag() {
    use crate::cli::FindCmd;
    for line in [
        "find const -0x1000 -d app --size 8",
        "-d app find const --size 8 -0x1000",
        "find const -0x1000 --size 8 -d app",
    ] {
        let c = try_parse_from(argv(line)).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert_eq!(c.db.as_deref(), Some("app"), "{line}");
        let Commands::Find {
            cmd: FindCmd::Const { value, size, .. },
        } = c.command
        else {
            panic!("{line}");
        };
        assert_eq!((value.as_str(), size), ("-0x1000", Some(8)), "{line}");
    }
}

#[test]
fn an_objective_c_method_is_no_flag() {
    use crate::cli::XrefCmd;
    let m = "-[Store save:to:]";
    for line in [
        format!("xref to '{m}' -d app --limit 5"),
        format!("-d app xref to '{m}' --limit 5"),
        format!("xref -d app to --limit=5 '{m}'"),
        format!("xref to --limit 5 -d app -- '{m}'"),
        format!("xrefs '{m}' --limit 5 -d app"),
        format!("-d app xref '{m}' --limit 5"),
    ] {
        let c = try_parse_from(argv(&line)).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert_eq!(c.db.as_deref(), Some("app"), "{line}");
        let Commands::Xref {
            cmd: XrefCmd::To { target, q, .. },
        } = c.command
        else {
            panic!("{line}");
        };
        assert_eq!((target.as_str(), q.limit), (m, Some(5)), "{line}");
    }
    // an option's value, long and short; several; one with an offset
    let Commands::Dec(d) = try_parse_from(argv("dec --at '-[A b]+0x10' '-[A b]' main '+[A c:]'"))
        .unwrap()
        .command
    else {
        panic!("not dec");
    };
    assert_eq!(d.at.as_deref(), Some("-[A b]+0x10"));
    assert_eq!(d.targets, ["-[A b]", "main", "+[A c:]"]);
    assert!(try_parse_from(argv("fn ls '-[Store'")).is_ok(), "a pattern");
    // a wrong flag beside one is the error, not the method
    let e = try_parse_from(argv("xref to '-[A b]' --bogus"))
        .unwrap_err()
        .to_string();
    assert!(e.contains("'--bogus'"), "{e}");
}
