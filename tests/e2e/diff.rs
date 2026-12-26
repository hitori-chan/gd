//! Two programs compared.

use std::path::PathBuf;

use serde_json::Value as Json;

use crate::harness::*;

#[test]
fn diff() {
    subject(
        "diff",
        &["hello"],
        phases![copies, two_builds, edits, imports],
    );
}

/// One instruction edited in each function, in a build where every address
/// is another: read from the GOT, from beside the code, or in two halves,
/// as a constant is too. The functions left alone are the same.
fn edits() {
    for (one, two) in [
        ("edits_i386.so", "edits_i386_2.so"),
        ("edits_riscv64.so", "edits_riscv64_2.so"),
        ("edits_thumb.o", "edits_thumb_2.o"),
    ] {
        gd_ok(&["open", one]);
        gd_ok(&["open", two]);
        let all = rows(&on(one, &["diff", "prog", "--vs", two]));
        let named = |start: &str| -> Vec<&Json> {
            let of = |r: &&Json| r["name"].as_str().is_some_and(|n| n.starts_with(start));
            all.iter().filter(of).collect()
        };
        let (same, edited) = (named("same_"), named("c_"));
        assert_eq!((same.len(), edited.len()), (6, 15), "{one}: {all:#?}");
        for r in same {
            assert!(r["changed"].is_null(), "{one}: {r}");
        }
        for r in edited {
            assert!(
                r["changed"] == true && r["other"] == r["name"],
                "{one}: {r}"
            );
        }
        let numbers = |n: &str| (named(n).first()).is_some_and(|r| r["numbers"] == true);
        assert!(numbers("c_store") && numbers("c_global"), "{one}: {all:#?}");
        assert!(!numbers("c_mask") && !numbers("c_field"), "{one}: {all:#?}");
    }
}

/// `diff data` and `diff fn` between two copies of a program.
fn copies() {
    gd_ok(&["open", "hello", "--name", "hello2"]);
    // A patched byte differs from the other copy's; reverted, it doesn't.
    let (addr, _) = marker();
    gd_ok(&["patch", "bytes", &addr, "71"]);
    let r = rows(&gd_ok(&["diff", "data", &addr, "8", "--vs", "hello2"]));
    assert!(
        r.len() == 1
            && r[0]["offset"] == "0x0"
            && r[0]["bytes"] == "71"
            && r[0]["other_bytes"] == "67",
        "diff data: {r:?}"
    );
    let d = json_obj("patch rm", &gd_ok(&["patch", "rm", &addr]));
    assert_eq!(d["reverted"], 1, "patch rm: {d}");
    let same = |args: &[&str]| msg("diff data", &gd_ok(&[&["diff", "data"][..], args].concat()));
    assert_eq!(
        same(&[&addr, "8", "--vs", "hello2"]),
        "the 8 bytes are the same"
    );
    assert_eq!(
        same(&["main", "32", "--vs", "hello2"]),
        "the 32 bytes are the same"
    );
    assert_eq!(
        same(&["main", "32", "--as", "u32", "--vs", "hello2"]),
        "the 8 values are the same"
    );
    // A note says which of the two it is about: here, where memory ends.
    let map = rows(&gd_ok(&["mem", "map"]));
    let at = |r: &Json, k: &str| u64::from_str_radix(r[k].as_str().unwrap(), 16).ok();
    let last = map
        .iter()
        .filter_map(|r| at(r, "end"))
        .find(|end| !map.iter().any(|r| at(r, "start") == Some(end + 1)))
        .unwrap();
    let out = gd(&["diff", "data", &format!("{last:#x}"), "8", "--vs", "hello2"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[gd] 1 of 8 bytes") && err.contains("[gd] hello2: 1 of 8 bytes"),
        "{err}"
    );
    // The same function in both copies (mul: no comment or rename in
    // it); two functions of one program.
    let d = json_obj("diff fn", &gd_ok(&["diff", "fn", "mul", "--vs", "hello2"]));
    assert!(
        d["similarity"] == 1.0 && d["b"]["program"] == "hello2",
        "diff fn --vs: {d}"
    );
    let out = gd_ok(&["diff", "fn", "main", "compute", "-o", "compact"]);
    assert!(
        out.starts_with("--- hello:main@") && out.contains("\n@@ -1,"),
        "unified diff:\n{out}"
    );
}

/// Two builds of one library: matched, addresses moved, work carried over.
fn two_builds() {
    fn row_with(rows: &[Json], key: &str, value: &str) -> Json {
        let row = rows.iter().find(|r| r[key] == value);
        row.unwrap_or_else(|| panic!("no {key} {value} in {rows:#?}"))
            .clone()
    }
    // (name, depth, status) of each row of `diff fn --depth`
    fn tree(func: &str) -> (Vec<(String, u64, String)>, Vec<Json>) {
        let r = rows(&on(
            "ring1",
            &["diff", "fn", func, "--vs", "ring2", "--depth", "2"],
        ));
        let word = |v: &Json| v.as_str().unwrap().to_string();
        let brief = r
            .iter()
            .map(|r| {
                (
                    word(&r["name"]),
                    r["depth"].as_u64().unwrap(),
                    word(&r["status"]),
                )
            })
            .collect();
        (brief, r)
    }
    fn expect(rows: &[(&str, u64, &str)]) -> Vec<(String, u64, String)> {
        rows.iter()
            .map(|(name, depth, status)| (name.to_string(), *depth, status.to_string()))
            .collect()
    }
    gd_ok(&["open", "ring1"]);
    gd_ok(&["open", "ring2"]);

    // `diff prog`: a row for each function, of either.
    let matched = || rows(&on("ring1", &["diff", "prog", "--vs", "ring2"]));
    let all = matched();
    let count = |filter: &str| {
        let kept = on(
            "ring1",
            &["diff", "prog", "--vs", "ring2", "-f", filter, "--count"],
        );
        kept.trim().to_string()
    };
    assert_eq!(
        (all.len(), &*count("changed"), &*count("only")),
        (16, "4", "2"),
        "{all:#?}"
    );
    // sum16 went, log_line came.
    assert_eq!(row_with(&all, "address", "00100380")["only"], "this");
    assert_eq!(row_with(&all, "other_address", "00100440")["only"], "other");
    // It grew.
    let push = row_with(&all, "name", "ring_push");
    assert!(
        push["other"] == "ring_push"
            && push["step"] == "symbol"
            && push["changed"] == true
            && push["numbers"].is_null()
            && push["similarity"].as_f64().is_some_and(|s| s < 0.9),
        "{push}"
    );
    // fail, with check's line in it, and a string that moved.
    let fail = row_with(&all, "address", "00100540");
    assert!(
        fail["other_address"] == "00100480"
            && fail["changed"] == true
            && fail["numbers"] == true
            && fail["renamed"].is_null(),
        "{fail}"
    );
    assert_eq!(count("numbers"), "1");
    let size = row_with(&all, "address", "00100580");
    assert!(
        size["name"] == "ring_size"
            && size["other"] == "ring_len"
            && size["renamed"] == true
            && size["changed"].is_null()
            && size["similarity"] == 1.0,
        "{size}"
    );
    let pop = row_with(&all, "name", "ring_pop");
    assert!(
        pop["changed"].is_null() && pop["renamed"].is_null() && pop["confidence"] == 1.0,
        "{pop}"
    );

    // Kept, until either program changes: then the new name shows. An
    // answer found again is another file, renamed over the first; one that
    // is read is only touched.
    let kept = || {
        let dir = base().join("state/gd/match");
        let files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|f| f.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "one answer for the pair: {files:?}");
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&files[0]).unwrap())
    };
    let first = kept();
    assert_eq!(matched(), all, "the kept answer");
    assert_eq!(kept(), first, "and not found again");
    on("ring2", &["sym", "rename", "0x100480", "fail_v2"]);
    assert_eq!(
        row_with(&matched(), "address", "00100540")["other"],
        "fail_v2",
        "found again after a write there"
    );
    assert_ne!(kept(), first);
    on("ring2", &["undo"]);
    let (code, err) = gd_err(&["-d", "ring1", "diff", "prog", "--vs", "ring1"]);
    assert!(
        code == Some(2) && err.contains("ring1 is this program"),
        "{err}"
    );

    // `diff addr`: a row for each, in order, and how it was found.
    let r = rows(&on(
        "ring1",
        &[
            "diff",
            "addr",
            "ring_push",
            "0x1005e8", // in it
            "0x1006a3", // the call of sum16
            "0x100380", // sum16
            "0x102010", // last_line
            "_DYNAMIC",
            "no_such_fn",
            "--vs",
            "ring2",
        ],
    ));
    let at = |r: &Json, k: &str| r[k].as_str().unwrap_or("-").to_string();
    let got: Vec<String> = r
        .iter()
        .map(|r| format!("{} {}", at(r, "how"), at(r, "other_address")))
        .collect();
    assert_eq!(
        got,
        [
            "match 00100510",
            "insn 00100524",
            "near 001005c9",
            "- -",
            "refs 00102010",
            "name 00101ec8",
            "- -",
        ],
        "{r:#?}"
    );
    assert!(
        r[0]["input"] == "ring_push" && r[0]["changed"] == true && r[0]["confidence"] == 1.0,
        "a function's row has its match: {}",
        r[0]
    );
    assert!(
        r[1]["loc"] == "ring_push+0x18" && r[1]["other"] == "ring_push+0x14",
        "{}",
        r[1]
    );
    assert!(at(&r[6], "error").contains("no_such_fn"), "{}", r[6]);
    let lost = ["diff", "addr", "ring_push", "0x100380", "--vs", "ring2"];
    let lost = [&lost[..], &["-f", "not other_address", "--count"]].concat();
    assert_eq!(on("ring1", &lost).trim(), "1", "only sum16 isn't there");

    // `export --for`: ring1's work, run on ring2.
    for args in [
        &["type", "create", "struct rg { unsigned head, tail; };"][..],
        &["sym", "rename", "0x100560", "check"],
        &["type", "apply", "check", "int check(rg *r)"],
        &["sym", "rename", "0x100540", "fail"],
        &["lvar", "rename", "ring_pop", "param_1", "ring"],
        // in crc, which is the same; in ring_push, which isn't; on it
        &["cmt", "set", "0x1004e8", "a byte"],
        &["cmt", "set", "0x1005d8", "stays"],
        &["cmt", "set", "ring_push", "adds one", "--kind", "func"],
        &["tag", "add", "ring_push", "todo"],
        // not there
        &["sym", "rename", "0x100380", "sum16"],
    ] {
        on("ring1", args);
    }
    let file = ws().join("ring2.gd");
    let to = file.to_str().unwrap();
    let said = json_obj(
        "export --for",
        &on("ring1", &["export", "--for", "ring2", "--out", to]),
    );
    let text = std::fs::read_to_string(&file).unwrap();
    let commands = |t: &str| -> Vec<String> {
        t.lines()
            .filter(|l| !l.starts_with('#'))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(said["commands"], commands(&text).len(), "{said}\n{text}");
    assert!(
        text.starts_with("# gd export of ring2 (sha256 ")
            && text.contains("\n# from ring1 (")
            && text.contains("left out: 1 comment, 1 name (not on a function matched"),
        "{text}"
    );
    for want in [
        "sym rename 0x001004a0 check\n",
        "sym rename 0x00100480 fail\n",
        "(rg *r)'\n",
        "cmt set 0x001003e8 --kind line 'a byte'\n",
        "cmt set 0x00100510 --kind func 'adds one'\n",
        "tag add 0x00100510 todo\n",
    ] {
        assert!(text.contains(want), "{want} in:\n{text}");
    }
    assert!(!text.contains("sum16") && !text.contains("stays"), "{text}");
    on("ring2", &["batch", to]);
    // an argument with its type set makes the whole prototype someone's own
    let typed = "lvar retype 0x00100580 a1 'uint *'\nlvar rename 0x00100580 a1 ring\n";
    let own = "type apply 0x00100580 'undefined __stdcall ring_pop(uint *ring)'\n";
    assert!(text.contains(typed), "{text}");
    assert_eq!(
        commands(&on("ring2", &["export"])),
        commands(&text.replace(typed, own)),
        "ring2 has what was carried"
    );
    let c = on("ring2", &["dec", "ring_pop", "-o", "c"]);
    assert!(
        c.contains("check(") && c.contains("ring[1]") && !c.contains("param_1"),
        "{c}"
    );

    // `diff fn --depth`: check is the same, and ring_size but for its name.
    let (got, r) = tree("ring_push");
    assert_eq!(
        got,
        expect(&[
            ("ring_push", 0, "changed"),
            ("fail", 2, "changed"),
            ("FUN_00100440", 1, "only there"),
        ]),
        "{r:#?}"
    );
    assert!(
        r[0]["added"].as_u64() > Some(0) && r[1]["added"] == 1 && r[1]["removed"] == 1,
        "{r:#?}"
    );
    let (got, r) = tree("ring_digest");
    assert_eq!(
        got,
        expect(&[("ring_digest", 0, "changed"), ("sum16", 1, "only here")]),
        "{r:#?}"
    );
    gd_ok(&["rm", "ring1", "--force"]);
    gd_ok(&["rm", "ring2", "--force"]);
}

/// What a library takes from others, functions and data, each once, and
/// what of it one of two takes alone.
fn imports() {
    gd_ok(&["open", "cold.so", "--no-analyze"]);
    gd_ok(&["open", "parts.so"]);
    let names = |r: &[Json], field: &str| -> Vec<String> {
        let mut all: Vec<_> = r
            .iter()
            .map(|r| r[field].as_str().unwrap_or("").to_string())
            .collect();
        all.sort_unstable();
        all
    };
    let theirs = [
        "_Unwind_Resume",
        "__gcc_personality_v0", // data: the unwind table points at it
        "complain",
        "gone",
        "note",
        "wide",
    ];
    let r = rows(&on("parts.so", &["sym", "ls", "-f", "import"]));
    let mut all = theirs.to_vec();
    all.insert(5, "two");
    assert_eq!(names(&r, "name"), all);
    let r = rows(&on("parts.so", &["sym", "ls", "complain"]));
    assert_eq!(r.len(), 1, "not again where its calls go: {r:?}");
    assert_eq!(
        json_obj("info", &on("parts.so", &["info", "-o", "json"]))["imports"],
        7
    );

    let r = rows(&on(
        "cold.so",
        &["diff", "prog", "--vs", "parts.so", "-f", "import"],
    ));
    let (here, there): (Vec<_>, Vec<_>) = r.into_iter().partition(|r| r["only"] == "this");
    assert_eq!(names(&here, "name"), ["report"]);
    assert_eq!(names(&there, "other"), theirs);

    // The names Ghidra makes up, only when asked for.
    let made = |args: &[&str]| on("parts.so", args).contains("LAB_");
    assert!(!made(&["sym", "ls"]) && made(&["sym", "ls", "--all"]));
}
