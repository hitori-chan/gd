//! What reads and writes an offset, however the compiler made the access.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;

use crate::harness::*;

#[test]
fn memory() {
    subject(
        "memory",
        &[],
        phases![x86, arm64, riscv, by_index, globals, indexes, made, merged],
    );
}

/// A source's own answers: a place, the function, and `r`, `w` or both.
fn answers(source: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for line in source.lines() {
        let Some((code, said)) = line.rsplit_once(" // ") else {
            continue;
        };
        let name = code.split('(').next().unwrap();
        let name = name.rsplit([' ', '*']).next().unwrap();
        for one in said.split(", ").filter(|s| *s != "-") {
            let (offset, how) = one.split_once(' ').unwrap();
            out.push((offset.into(), name.into(), how.into()));
        }
    }
    out
}

fn target(offset: &str) -> String {
    match offset.strip_prefix('-') {
        Some(n) => format!("*($p - {n})"),
        None => format!("*($p + {offset})"),
    }
}

type Users = BTreeMap<String, BTreeSet<(String, char)>>;

/// Every target, by one `batch`: the functions that touch it, how.
fn found(program: &str, targets: &[String], more: &str) -> Users {
    let list: String = targets
        .iter()
        .map(|t| format!("xref to '{t}' --fields loc,kind {more}\n"))
        .collect();
    let out = ok(
        &["batch"],
        run(&ws(), &["-d", program, "batch", "-"], &[], Some(&list)),
    );
    let mut all = BTreeMap::new();
    for part in out.split("# ").filter(|p| !p.trim().is_empty()) {
        let (head, body) = part.split_once('\n').unwrap();
        let target = targets.iter().find(|t| head.contains(*t)).unwrap();
        let of = rows(body)
            .iter()
            .map(|r| {
                let loc = r["loc"].as_str().unwrap();
                let function = loc.split("+0x").next().unwrap().to_string();
                (
                    function,
                    r["kind"].as_str().unwrap().chars().next().unwrap(),
                )
            })
            .collect();
        all.insert(target.clone(), of);
    }
    all
}

/// Each offset has the function that touches it, and no other: a list that
/// is short looks complete.
fn offsets(program: &str) {
    gd_ok(&["open", &format!("{program}.so")]);
    let want = answers(include_str!("../fixtures/offsets.c"));
    assert_eq!(want.len(), 60, "{want:?}");
    let asked: Vec<String> = want.iter().map(|w| target(&w.0)).collect();
    let got = found(program, &asked, "");
    let mut wrong = Vec::new();
    for (offset, function, how) in &want {
        let mine: BTreeSet<_> = how.chars().map(|c| (function.clone(), c)).collect();
        let theirs = got.get(&target(offset)).cloned().unwrap_or_default();
        if theirs != mine {
            wrong.push(format!("{offset}: {theirs:?}, not {mine:?}"));
        }
    }
    assert!(wrong.is_empty(), "{program}:\n{}", wrong.join("\n"));
}

fn x86() {
    offsets("offsets_x86_64");
}

fn arm64() {
    offsets("offsets_aarch64");
}

fn riscv() {
    offsets("offsets_riscv64");
}

/// Which of the functions reads or writes each place of a global's, in each
/// of `programs`.
fn places(want: &[(String, String, String)], programs: &[&str], more: &str) {
    let target = |at: &str| format!("*(&{})", at.replace('+', " + "));
    let asked: Vec<String> = want.iter().map(|w| target(&w.0)).collect();
    for file in programs {
        gd_ok(&["open", file]);
        let program = file.split('.').next().unwrap();
        let got = found(program, &asked, more);
        let mut wrong = Vec::new();
        for (at, function, how) in want {
            let theirs = &got[&target(at)];
            let kinds: String = theirs
                .iter()
                .filter(|(f, _)| f == function)
                .map(|(_, kind)| *kind)
                .collect();
            if kinds != how.replace('!', "") {
                wrong.push(format!("{at}: {theirs:?}, not {how} by {function}"));
            }
        }
        assert!(wrong.is_empty(), "{file}:\n{}", wrong.join("\n"));
    }
}

/// An index of few bits leads to each of its elements, and nowhere else: no
/// `--all` is needed for that.
fn indexes() {
    let want = answers(include_str!("../fixtures/indexes.c"));
    assert_eq!(want.len(), 62, "{want:?}");
    let programs = ["indexes_x86_64", "indexes_aarch64.so", "indexes_armv7.o"];
    places(&want, &programs, "");
    // By the address alone, where no reference shows it; a function that has
    // one is there once.
    for (at, loc, kind) in [
        ("i_bytes+0x3fc", "bytes+", "read"),
        ("i_wide+0x20", "wide+", "read"),
        ("i_nibble+0x3c", "nibble+", "write"),
        ("i_mask+0x40", "mask+", "data"),
    ] {
        let r = rows(&on("indexes_x86_64", &["xref", "to", at]));
        assert!(
            r.len() == 1 && r[0]["kind"] == kind && r[0]["loc"].as_str().unwrap().starts_with(loc),
            "{at}: {r:?}"
        );
    }
    for at in ["i_mask+0x3c", "i_wide+0x28", "i_two+0xd0"] {
        let r = rows(&on("indexes_x86_64", &["xref", "to", at]));
        assert!(r.is_empty(), "{at}: {r:?}");
    }
}

/// The address of a table, made over two instructions: Ghidra refers to what
/// is read there, and of a table read by an index knows nothing.
fn made() {
    for file in ["indexes_armv7.o", "indexes_aarch64.so"] {
        gd_ok(&["open", file]);
        let program = file.split('.').next().unwrap();
        for (function, table) in [
            ("first", "i_first"),
            ("end", "i_end"),
            ("mask", "i_mask"),
            ("bytes", "i_bytes"),
            ("by16", "i_by16"),
            ("its_sign", "i_signed"),
            ("align", "i_align"),
            ("quarter", "i_quarter"),
            ("three", "i_three"),
            ("rest", "i_rest"),
            ("bit", "i_bit"),
            ("letter", "i_letter"),
            ("nibble", "i_nibble"),
            ("back", "i_back"),
            ("both", "i_two"),
            ("wide", "i_wide"),
        ] {
            let r = rows(&on(program, &["xref", "to", table]));
            assert!(
                r.len() == 1
                    && r[0]["loc"]
                        .as_str()
                        .unwrap()
                        .starts_with(&format!("{function}+")),
                "{program}, {table}: {r:?}"
            );
        }
    }
}

/// Each instruction that reads or writes a global has its row, though the C
/// has two reads as one, and a vector's store as words.
fn merged() {
    gd_ok(&["open", "merged.o"]);
    let mem = |f: &str| -> Vec<(String, u64, String, String)> {
        let text = |r: &Json, k: &str| r[k].as_str().unwrap().to_string();
        rows(&on("merged", &["fn", "mem", f]))
            .iter()
            .map(|r| {
                let size = r["size"].as_u64().unwrap();
                let at = text(r, "address").trim_start_matches('0').to_string();
                (at, size, text(r, "kind"), text(r, "expr"))
            })
            .collect()
    };
    let want = |all: &[(&str, u64, &str, &str)]| -> Vec<(String, u64, String, String)> {
        all.iter()
            .map(|r| (r.0.into(), r.1, r.2.into(), r.3.into()))
            .collect()
    };
    assert_eq!(
        mem("twice"),
        want(&[
            ("10008", 4, "load", "counter"),
            ("10014", 4, "load", "counter")
        ])
    );
    assert_eq!(
        mem("bump"),
        want(&[
            ("10028", 4, "load", "counter"),
            ("10034", 4, "load", "limit"),
            ("10048", 4, "load", "counter"),
            ("10054", 4, "store", "sum")
        ])
    );
    let all = mem("fill");
    assert!(all.iter().all(|r| r.0 == "10068" && r.2 == "store"));
    let mut bytes = BTreeSet::new();
    for r in &all {
        let from = r.3.strip_prefix("block").unwrap();
        let from = from.strip_prefix("+0x").unwrap_or("0");
        let from = u64::from_str_radix(from, 16).unwrap();
        bytes.extend(from..from + r.1);
    }
    assert_eq!(bytes, (0..16).collect(), "all it writes: {all:?}");
    assert_eq!(
        mem("move"),
        want(&[
            ("10084", 8, "load", "block+0x10"),
            ("10084", 8, "load", "block+0x18"),
            ("1008c", 8, "store", "copy+0x10"),
            ("1008c", 8, "store", "copy+0x18")
        ])
    );
    // An address only its members are read by isn't taken: `parts` reads two.
    let r = rows(&on("merged", &["xref", "to", "group"]));
    assert!(r.len() == 1 && r[0]["loc"] == "give+0x4", "{r:?}");
    // A pointer in an array on the stack is that element, not the stack.
    let exprs: Vec<_> = mem("kept").into_iter().map(|r| r.3).collect();
    assert_eq!(exprs, ["local_18[0]+0x10", "local_18[2]+0x14"]);
}

/// Tables side by side: a loop down starts at the next one's name, and code
/// may go by any part of one. `!`: the function doesn't go there.
fn globals() {
    let want = answers(include_str!("../fixtures/globals.c"));
    assert_eq!(want.len(), 26, "{want:?}");
    let programs = ["globals_x86_64.so", "globals_aarch64.so"];
    places(&want, &programs, "--all");
    let mem = |f: &str| rows(&on("globals_x86_64", &["fn", "mem", f]));
    let exprs = |f: &str| -> Vec<String> {
        let all = mem(f);
        let text = |r: &Json| r["expr"].as_str().unwrap().to_string();
        all.iter().map(text).collect()
    };
    assert_eq!(exprs("recs"), ["t_recs+0xf0-$k*0x20"], "down from the end");
    assert_eq!(
        exprs("two"),
        ["t_two+0xf0-$k*0x20", "t_two+0xf8+($k*0x20-$j*0x20)"],
        "up from where a loop before it stopped"
    );
    let all = mem("pick");
    assert_eq!(all[0]["is"], "t_pick+0x18 or t_pick+0x78", "{all:?}");
}

fn by_index() {
    // An element past the first is counted, and listed when asked for.
    let far = "*($p + 0xa34)"; // indexed4: 0xa24, and 4 bytes each
    let o = gd(&["-d", "offsets_aarch64", "xref", "to", far]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        rows(&String::from_utf8_lossy(&o.stdout)).is_empty()
            && err.contains("through an index: --all"),
        "{err}"
    );
    let all = rows(&on("offsets_aarch64", &["xref", "to", far, "--all"]));
    let r = all
        .iter()
        .find(|r| r["loc"].as_str().unwrap().starts_with("indexed4"));
    assert_eq!(r.unwrap()["k"], 4, "{all:?}");

    // How each way of making one reads.
    let mem = |f: &str| rows(&on("offsets_aarch64", &["fn", "mem", f]));
    let r = &mem("unused")[0];
    assert!(
        r["unused"] == true && r["offset"] == "0x1304" && r["base"] == "x0",
        "a read nothing uses: {r}"
    );
    let r = &mem("set_call")[0];
    assert!(
        r["call"] == "memset" && r["size"] == 0x300 && r["expr"] == "param_1+0x1d04",
        "a call that writes: {r}"
    );
    let r = &mem("loop_field")[0];
    assert!(
        r["base"] == "param_1" && r["offset"] == "0x51c",
        "a loop's pointer is where it started: {r}"
    );
    // Of two pointers, both.
    let all = mem("choice");
    assert_eq!(all[0]["is"], "param_1+0xe24 or param_2+0xf34", "{all:?}");
    // Of several functions, one with no code is said, and the rest are read.
    let o = gd(&["-d", "offsets_aarch64", "fn", "mem", "unused", "put", "rmw"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        rows(&String::from_utf8_lossy(&o.stdout)).len() == 3 && err.contains("put"),
        "{err}"
    );
}
