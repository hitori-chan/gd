//! What the functions' C says of memory and calls.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use serde_json::{Value as Json, json};

use crate::harness::*;

#[test]
fn code() {
    subject("code", &[], phases![accesses, endless, outlined]);
}

fn accesses() {
    // What the functions' C says of memory and calls (access.cpp).
    gd_ok(&["open", "access.o"]);
    let ac = |args: &[&str]| on("access", args);
    let col = |r: &[Json], k: &str| -> Vec<String> {
        r.iter()
            .map(|r| {
                r[k].as_str()
                    .map_or_else(|| r[k].to_string(), str::to_string)
            })
            .collect()
    };

    // find c: the lines dec prints, numbered as it numbers them.
    let r = rows(&ac(&["find", "c", "g_dev"]));
    assert!(
        r.iter().any(|r| r["function"] == "dev_reset")
            && r.iter().any(|r| r["function"] == "dev_state"),
        "find c: {r:?}"
    );
    for r in &r {
        let (f, n) = (r["function"].as_str().unwrap(), r["line"].as_u64().unwrap());
        let line = ac(&["dec", f, "--lines", &format!("{n}:{n}"), "-o", "c"]);
        assert!(
            line.contains(r["text"].as_str().unwrap()),
            "line {n} of {f}: {line} is not {r}"
        );
    }
    // an offset the C doesn't print: what finds it without
    let out = gd(&["-d", "access", "find", "c", "+ 0x7A9) = "]);
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        said.contains("`gd find const 0x7A9` finds the number")
            && said.contains("`gd xref to '*($p + 0x7A9)'`"),
        "{said}"
    );
    let only = rows(&ac(&["find", "c", "g_dev", "-f", "function = dev_state"]));
    assert!(!only.is_empty() && only.iter().all(|r| r["function"] == "dev_state"));
    assert_eq!(
        rows(&ac(&[
            "find",
            "c",
            "--regex",
            r"reg_(read|write)\(.*0x1[04]"
        ]))
        .len(),
        2
    );
    // For so long and no longer: what it got to, and what it didn't.
    gd_ok(&["open", "hello"]);
    let raw = |ms: u32| {
        let args = json!({"pattern": "main", "within_ms": ms}).to_string();
        json_obj(
            "find_c",
            &gd_ok(&["-d", "hello", "raw", "find_c", &args, "-o", "json"]),
        )
    };
    let d = raw(1);
    assert!(
        d["unsearched"] == d["of"] && d["rows"] == json!([]),
        "in 1 ms: {d}"
    );
    // a data symbol's uses are to be had without the C
    let late = json!({"pattern": "&__TMC_END__", "within_ms": 1}).to_string();
    let o = gd(&["-d", "hello", "raw", "find_c", &late]);
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(
        said.contains("without the C: `gd xref to __TMC_END__` lists what uses it"),
        "{said}"
    );
    let d = raw(600_000);
    assert!(
        d["unsearched"].is_null() && !d["rows"].as_array().unwrap().is_empty(),
        "to its end: {d}"
    );
    let all = on("hello", &["find", "c", "main"]);
    assert_eq!(
        on("hello", &["find", "c", "main", "--timeout", "600"]),
        all,
        "the same rows, in the same order"
    );
    let o = gd(&["-d", "access", "find", "c", "reg_.*0x10"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("--regex"), "a pattern is text: {err}");
    // What is kept follows the program.
    ac(&["sym", "rename", "dev_state", "dev_level"]);
    assert_eq!(rows(&ac(&["find", "c", "dev_level("])).len(), 1);
    ac(&["undo"]);
    assert_eq!(rows(&ac(&["find", "c", "dev_level("])).len(), 0);
    assert_eq!(rows(&ac(&["find", "c", "dev_state("])).len(), 1);

    // What each call passes: constants, one of two, the rest as the C has it.
    let r = rows(&ac(&["find", "calls", "reg_write", "--args"]));
    assert!(
        r.len() == 1
            && r[0]["arg1"] == "0x10"
            && r[0]["arg2"] == "5 or 0x12"
            && r[0]["line"].is_u64(),
        "find calls --args: {r:?}"
    );

    // What the object holds: every offset the methods touch.
    let r = rows(&ac(&["class", "fields", "Dev"]));
    assert_eq!(
        col(&r, "offset"),
        ["0x0", "0x8", "0xc", "0x10", "0x18"],
        "class fields: {r:?}"
    );
    assert!(
        r[4]["passed"] == 1 && r[4]["in"] == json!(["start"]),
        "an object inside, given to a function: {r:?}"
    );
    assert!(
        r[1]["writes"] == 2
            && r[1].get("reads").is_none()
            && r[1]["methods"] == 2
            && r[3]["size"] == 8,
        "class fields: {r:?}"
    );
    let (code, err) = gd_err(&["-d", "access", "class", "fields", "Dex"]);
    assert!(code == Some(1) && err.contains("Dev"), "{err}");

    // fn mem: values, uses and conditions; --depth: a callee's accesses
    // where it is called, the caller's arguments put in.
    let r = rows(&ac(&["fn", "mem", "Dev::start", "-f", "kind = store"]));
    assert!(
        r.len() == 1
            && r[0]["expr"] == "this+0x8"
            && r[0]["value"] == "1"
            && r[0].get("function").is_none(),
        "fn mem: {r:?}"
    );
    let r = rows(&ac(&[
        "fn",
        "mem",
        "Dev::start",
        "--depth",
        "1",
        "-f",
        "kind = store",
    ]));
    assert_eq!(
        col(&r, "function"),
        ["reg_write", "ring_push", "ring_push", "Dev::start"],
        "in the order the C runs: {r:?}"
    );
    assert_eq!(r[0]["expr"], "*(this+0x10)+0x110", "{r:?}");
    assert!(
        r[1]["value"] == "0xabc"
            && r[1]["base"] == "this"
            && r[1]["offset"] == "0x20"
            && r[1]["scale"] == 4
            && r[1]["cond"]
                .as_str()
                .is_some_and(|c| c.matches("if (").count() == 2),
        "the call's condition, then its own: {r:?}"
    );
    let r = rows(&ac(&[
        "fn",
        "mem",
        "Dev::stop",
        "--via",
        "reg_read",
        "-f",
        "kind = call",
    ]));
    assert!(
        r.len() == 1 && r[0]["expr"] == "reg_read(*(this+0x10), 0x14)",
        "--via: {r:?}"
    );

    // Memory a global leads to, with or without casts.
    let mem = |t: &str| {
        rows(&ac(&["xref", "to", t]))
            .iter()
            .map(|r| {
                let at = r["loc"].as_str().unwrap();
                let f = at.split('+').next().unwrap();
                format!("{f} {}", r["kind"].as_str().unwrap())
            })
            .collect::<Vec<_>>()
    };
    let state = ["dev_reset write", "dev_state read"];
    assert_eq!(mem("*(g_dev + 8)"), state);
    assert_eq!(mem("*(uint *)(g_dev + 8)"), state);
    assert_eq!(mem("*(*(g_dev + 0) + 4)"), ["dev_reset write"]);
    assert_eq!(mem("*(g_recs + 0x38)"), ["rec_get read"], "one element's");
    let mut any = mem("*(&g_recs + 0x10*$k + 8)");
    any.sort();
    assert_eq!(any, ["rec_get read", "rec_get read", "rec_set write"]);
    let r = rows(&ac(&["fn", "mem", "rec_set", "-f", "value = param_2"]));
    assert_eq!(r[0]["expr"], "g_recs+0x8+param_1*0x10", "{r:?}");
    let mut any = mem("*($p + 8)");
    any.sort();
    assert_eq!(
        any,
        [
            "Dev::start write",
            "Dev::stop write",
            "dev_reset write",
            "dev_state read",
            "ring_push write", // slots[r->head]: slots start there
        ]
    );
    // "Any" inside another pointer isn't looked for: said, not left out.
    for t in ["*(*($p + 8) + 4)", "*(g_recs[$k] + 8)"] {
        let (code, err) = gd_err(&["-d", "access", "xref", "to", t]);
        assert_eq!(code, Some(2), "{t}: {err}");
    }
    let (code, err) = gd_err(&["-d", "access", "xref", "to", "*(g_recs + "]);
    assert!(
        code == Some(2) && err.contains("write one as dec prints it"),
        "{err}"
    );

    // A caller's caller nests under it.
    let tree = ac(&["cg", "callees", "Dev::start", "--depth", "2", "-o", "tree"]);
    assert!(
        tree.starts_with("reg_write (") && tree.contains("\nring_push ("),
        "cg -o tree:\n{tree}"
    );

    // Nothing registers Dev's size: its methods reach 0x18, an object whose
    // address they pass on.
    let o = gd(&["-d", "access", "type", "field", "Dev", "8", "state", "uint"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && err.contains("Dev takes 0x20 bytes, what its methods reach"),
        "type field on a class of unknown size: {err}"
    );
    let c = ac(&["dec", "Dev::start"]);
    assert!(c.contains("this->state = 1;"), "the member in the C:\n{c}");
    ac(&["undo"]);

    // The C outlives its bridge, but for what was written since; a bridge
    // that made any again would write the file anew.
    let kept = || -> Vec<(PathBuf, u64)> {
        let dir = base().join(format!("projects/{}.rep/gd", project()));
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|f| f.unwrap())
            .filter(|f| f.path().extension().is_some_and(|e| e == "c"))
            .map(|f| (f.path(), f.metadata().unwrap().ino()))
            .collect();
        files.sort();
        files
    };
    let lines = || ac(&["find", "c", "g_dev", "-o", "jsonl"]);
    let before = lines();
    gd_ok(&["close"]);
    let files = kept();
    assert!(!files.is_empty(), "no C kept");
    assert_eq!(lines(), before, "the C of the bridge before");
    gd_ok(&["close"]);
    assert_eq!(kept(), files, "the C was made again");
    ac(&["sym", "rename", "dev_state", "dev_state2"]);
    gd_ok(&["close"]);
    let renamed = before.replace("dev_state", "dev_state2");
    assert_eq!(lines(), renamed, "a write before the C is read");
    // One that isn't whole is made again.
    gd_ok(&["close"]);
    for (f, _) in kept() {
        let half = std::fs::metadata(&f).unwrap().len() / 2;
        let f = std::fs::File::options().write(true).open(f).unwrap();
        f.set_len(half).unwrap();
    }
    assert_eq!(lines(), renamed, "after a file cut short");

    // Ghidra reads the names of settings at the first question, with no lock:
    // they are there before two decompilers ask, after an undo too.
    let names = r#"
        var out = new StringBuilder();
        for (Class<?> c = p.getDataTypeManager().getClass(); c != null; c = c.getSuperclass()) for (var f : c.getDeclaredFields()) {
            if (!f.getType().getSimpleName().equals("SettingsDBAdapter")) continue;
            f.setAccessible(true);
            var names = f.get(p.getDataTypeManager());
            var forget = names.getClass().getDeclaredMethod("invalidateNameCache");
            forget.setAccessible(true);
            forget.invoke(names);
            bridge.code.Decompiler.each(p, java.util.List.of(), 1, monitor, dr -> {});
            var read = names.getClass().getDeclaredField("nameStringMap");
            read.setAccessible(true);
            out.append(f.getName()).append(read.get(names) != null ? " read " : " not read ");
        }
        out.toString()"#;
    let read = ac(&["java", names]);
    assert!(
        read.contains("instanceSettingsAdapter read settingsAdapter read"),
        "{read}"
    );
}

fn endless() {
    // The decompiler alone never comes to an end with `runs` (endless.cc):
    // not in a search, whose rows say whose C they are from
    gd_ok(&["open", "endless.so"]);
    let its = "doesn't seem to end with runs as it is typed";
    let all = |args: &[&str]| {
        let args = [args, &["-d", "endless"]].concat();
        let out = gd(&args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (rows(&ok(&args, out)), said)
    };
    let (found, said) = all(&["find", "c", "main.count"]);
    assert!(found.len() == 1 && said.contains(its), "{said}\n{found:?}");
    let (found, said) = all(&["find", "c", "step"]);
    assert!(
        found.iter().any(|r| r["function"] == "settles") && said.contains(its),
        "{said}\n{found:?}"
    );
    let (found, said) = all(&["find", "c", "main->count"]);
    assert!(
        found.len() == 1 && !said.contains("ptrsubundo"),
        "`fill` alone:\n{said}\n{found:?}"
    );
    let (found, said) = all(&["xref", "to", "Main.count"]);
    assert!(said.contains(its), "{said}\n{found:?}");
    let dec = |f: &str| {
        let args = ["dec", f, "-d", "endless", "--timeout", "60"];
        let out = gd(&args);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (ok(&args, out), said)
    };
    let (c, said) = dec("runs");
    assert!(
        c.contains("tool->step") && c.contains("main.count;"),
        "its C:\n{c}"
    );
    assert!(
        said.contains(its) && said.contains("`ptrsubundo`"),
        "{said}"
    );
    let (c, said) = dec("settles");
    assert!(c.contains("tool->step") && !said.contains("ptrsubundo"));
    // Both as they are after a write, and for a search.
    on("endless", &["lvar", "rename", "runs", "tool", "chosen"]);
    let (c, said) = dec("runs");
    assert!(
        c.contains("chosen->step") && said.contains("`ptrsubundo`"),
        "{said}\n{c}"
    );
    let found = rows(&on("endless", &["find", "c", "step"]));
    assert!(
        ["runs", "settles"]
            .iter()
            .all(|f| found.iter().any(|r| r["function"] == *f)),
        "{found:?}"
    );
}

/// What a compiler outlined is in its place in the C (outlined.c).
fn outlined() {
    let d = json_obj("open", &gd_ok(&["open", "outlined"]));
    assert_eq!(d["outlined"], 15, "each part, and no whole function: {d}");
    let dec = |f: &str| on("outlined", &["dec", f]);
    let has = |f: &str, all: &[&str]| {
        let c = dec(f);
        for want in all {
            assert!(c.contains(want), "{want}: {c}");
        }
        for no in ["FUN_00110b", "FUN_00110c", "inline", "injection"] {
            assert!(!c.contains(no), "{no}: {c}");
        }
        c
    };
    let c = has(
        "keep",
        &[
            "long keep(undefined8 param_1,undefined8 param_2,ulong param_3,long param_4)",
            "= get(param_2,", // a part that jumps to it, twice in here
            "exit(",
            "FUN_00110638(",
            " * param_4)",
        ],
    );
    assert_eq!(c.matches("get(").count(), 3, "{c}");
    // one that ends with a jump to what a register says: the rest is there
    let c = has("post", &["param_1[5] = ", "param_1[6] = "]);
    assert_eq!(c.matches("+ 0x18))(").count(), 2, "{c}");
    assert!(c.contains("get(") && c.contains("put("), "{c}");
    has("tell_more", &["return param_1[5] + lVar1;"]);
    // one that jumps back into the function it is of
    let c = has("FUN_00110814", &[]);
    assert_eq!(c.matches("= FUN_00110814(param_1 + ").count(), 2, "{c}");
    // whole functions, a jump to a part each, and the calls of them
    has("peek", &["get(param_1 + "]);
    has(
        "peeks",
        &[
            "= peek(param_1,1)",
            "= FUN_00110acc(param_1,2)",
            "= peek_most(param_1,3)",
        ],
    );
    // what saves registers and gives them back has names of its own
    let d = json_obj("open", &gd_ok(&["open", "outlined_prologs.o"]));
    assert_eq!(d["outlined"], 21, "{d}");
    let c = on("outlined_prologs.o", &["dec", "keep"]);
    assert!(
        c.contains("param_4") && !c.contains("OUTLINED") && !c.contains("unaff_"),
        "{c}"
    );
    // Ghidra's word of such a name took two lines, and none is off by it
    let c = on("outlined_prologs.o", &["dec", "keep", "--addr"]);
    let line = c.lines().find(|x| x.contains("= add(")).unwrap();
    assert!(line.starts_with("00100064 "), "{c}");

    // one called once, one that passes on an address in its caller's stack
    // and one between them; and what looks like one (outlined_once.s)
    let d = json_obj("open", &gd_ok(&["open", "outlined_once"]));
    assert_eq!(d["outlined"], 3, "{d}");
    let c = on("outlined_once", &["dec", "one", "two", "use", "next"]);
    for want in [
        "get(param_1,param_1[1])",
        "get(auStack_10,0x10)",
        "put(1,lVar1)",
        "= FUN_001104c0()",
        "FUN_001104c8()",
        "FUN_001104f4()",
    ] {
        assert!(c.contains(want), "{want}: {c}");
    }
    assert!(!c.contains("gate("), "{c}");

    // an unwind table names each: nobody's use of it
    let d = json_obj("open", &gd_ok(&["open", "outlined_unwind"]));
    assert_eq!(d["outlined"], 13, "but the last: {d}");
    // each line's address is still its own
    let at = |f: &str, l: &str| {
        let c = on("outlined", &["dec", f, "--addr"]);
        let line = c.lines().find(|x| x.contains(l)).unwrap();
        line.split_whitespace().next().unwrap().to_string()
    };
    assert_eq!(at("keep", "FUN_00110638("), "001106a0");
    let out = gd(&["dec", "FUN_00110b48", "-d", "outlined"]);
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        said.contains("FUN_00110b48 is code the compiler outlined"),
        "{said}"
    );
}
