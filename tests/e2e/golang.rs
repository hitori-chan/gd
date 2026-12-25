//! Go programs: what gd adds to Ghidra's analysis of one, on a program of a
//! Go newer than Ghidra knows (1.27; Ghidra 12.2 reads up to 1.26).

use crate::harness::*;
use serde_json::Value as Json;

#[test]
fn golang() {
    subject(
        "golang",
        &[],
        phases![
            tables,
            types,
            prototypes,
            reads_as_source,
            whole,
            resumed,
            every_processor
        ],
    );
}

/// What `export` would write of each type makes the same one in a program
/// without it: names with spaces, braces and slashes, arrays of no length,
/// structures with nothing in them.
fn types() {
    let code = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e2e/types/There.java");
    let out = gd_ok(&["java", "-F", code, "-o", "json"]);
    let d = json_obj("types", &out);
    assert!(
        d["types"].as_u64() > Some(700) && d.get("wrong").is_none(),
        "{d}"
    );
}

/// The import: Go's tables read, and what gd's steps set.
fn tables() {
    let out = gd_ok(&["open", "goclient", "-o", "json"]);
    let d = json_obj("open goclient", &out);
    assert!(
        d["functions"].as_u64() > Some(1700)
            && d["go_prototypes"].as_u64() > Some(300)
            && d["go_tags"] == 3,
        "{d}"
    );
    // The names, and a method's namespace, its package.
    let sleep = first_row(&gd_ok(&["fn", "ls", "Client).Sleep"]));
    assert_eq!(sleep["name"], "main::main.(*Client).Sleep");
    // The types, with each field's tag.
    let c = gd_ok(&["type", "get", "main.Hello", "-o", "compact"]);
    for line in [
        "string ID; // 0x0 json:\"id\"",
        "uint64 Session; // 0x10 json:\"user,omitempty\"",
        "string Path; // 0x18 json:\"work_dir\" xml:\"path\"",
        "int Plain; // 0x28\n",
    ] {
        assert!(c.contains(line), "{line} in:\n{c}");
    }
    // What Ghidra keeps of a call's own signature is no name.
    let kept = rows(&gd_ok(&["sym", "ls", "override::"]));
    assert!(kept.is_empty(), "{kept:?}");
    // A Mach-O's symbol table is no text of the program's: only with --all.
    let import = |all: &[&str]| {
        rows(&gd_ok(
            &[&["str", "ls", "_pthread_cond_wait"], all].concat(),
        ))
    };
    assert!(import(&[]).is_empty(), "{:?}", import(&[]));
    assert!(!import(&["--all"]).is_empty(), "str ls --all");
    // None of it is the user's work.
    let work = gd_ok(&["export"]);
    assert!(work.lines().all(|l| l.starts_with('#')), "{work}");
}

/// A function's parameters: a method's receiver as Go's tables type it, the
/// others as many as the registers its stack check stores.
fn prototypes() {
    let sig = |f: &str| {
        let d = json_obj("fn get", &gd_ok(&["fn", "get", f, "-o", "json"]));
        d["signature"].as_str().unwrap().to_string()
    };
    let sleep = sig("main.(*Client).Sleep");
    assert!(
        sleep.ends_with("(main.Client * self, undefined8 param_2)"),
        "{sleep}"
    );
    // None, said by a stack check that stores nothing.
    assert!(
        sig("main.main").ends_with("main.main(void)"),
        "{}",
        sig("main.main")
    );
    // Without a stack check, from the record a stack trace is printed by.
    let nosplit = sig("runtime.(*mspan).refillAllocCache");
    assert!(
        nosplit.ends_with("(runtime.mspan * self, undefined2 param_2)"),
        "{nosplit}"
    );
}

/// The C: each argument in its place, on a stack that a call leaves as it
/// was, and nothing read past a call that never returns.
fn reads_as_source() {
    let sleep = gd_ok(&["dec", "main.(*Client).Sleep"]);
    assert!(sleep.contains("+ param_2 * 0x3b9aca00);"), "{sleep}");
    let main = gd_ok(&["dec", "main.main"]);
    for line in [
        "->sleep = 0xb2d05e00;",
        "WARNING: Subroutine does not return",
        "runtime_panicBounds();",
    ] {
        assert!(main.contains(line), "{line} in:\n{main}");
    }
    // `c.Sleep(len(os.Args))`
    let call = main.lines().find(|l| l.contains("Sleep(")).unwrap();
    assert_eq!(call.matches(',').count(), 1, "{main}");
    for misread in ["register0x", "in_stack_", "in_x"] {
        assert!(!main.contains(misread), "{misread} in:\n{main}");
        assert!(!sleep.contains(misread), "{misread} in:\n{sleep}");
    }
    // Its caller, by the function's name.
    let callers = rows(&gd_ok(&[
        "xref",
        "to",
        "main.(*Client).Sleep",
        "-f",
        "kind ~ call",
    ]));
    assert!(
        callers.len() == 1
            && callers[0]["loc"]
                .as_str()
                .unwrap()
                .starts_with("main::main.main+"),
        "{callers:?}"
    );
}

/// Functions whole: `runtime.mcall` goes on with the scheduler's stack and has
/// no return, yet comes back to whoever waits by it, and what follows the
/// call is code of the caller. None is made of a part of one.
fn whole() {
    let get = |f: &str| json_obj("fn get", &gd_ok(&["fn", "get", f, "-o", "json"]));
    for f in ["runtime.mcall", "runtime.gopark", "runtime.Gosched"] {
        assert_ne!(get(f)["noret"], true, "{f}");
    }
    for f in ["runtime.throw", "runtime.gopanic", "runtime.sysmon"] {
        assert_eq!(get(f)["noret"], true, "{f}");
    }
    // It waits for a sender, then looks at what woke it.
    let c = gd_ok(&["dec", "runtime.chanrecv"]);
    let (_, after) = c.split_once("runtime_gopark(").expect(&c);
    assert!(after.contains("runtime_releaseSudog("), "{c}");
    // Go's tables name every function there is.
    let unnamed = rows(&gd_ok(&["fn", "ls", "FUN_"]));
    assert!(unnamed.is_empty(), "{unnamed:?}");
    // Where one goes on that has recovered from a panic is code of it.
    let labels = rows(&gd_ok(&["sym", "ls", "_deferreturn"]));
    assert!(!labels.is_empty(), "Ghidra's labels for those");
    let starts = gd_ok(&["fn", "ls", "_deferreturn"]);
    assert!(rows(&starts).is_empty(), "{starts}");
    let gaps = gd_ok(&["fn", "gaps", "-f", "NOT padding"]);
    assert!(!gaps.contains("deferreturn"), "{gaps}");
}

/// Where a function goes on that has recovered from a panic, on a processor
/// Ghidra has no labels there for: no function, and no gap.
fn resumed() {
    gd_ok(&["open", "go_386"]);
    let of = |args: &[&str]| rows(&gd_ok(&[&["-d", "go_386"], args].concat()));
    let starts: Vec<_> = of(&["fn", "ls"])
        .iter()
        .map(|f| f["address"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        starts,
        [
            "004010e0", "00401120", "00401150", "0040115a", "00401164", "0040116e", "00401180",
            "004011b0", "004011c0", "004011d0"
        ]
    );
    let code = |more: &[&str]| of(&[&["fn", "gaps", "-f", "NOT padding"], more].concat());
    assert!(code(&[]).is_empty(), "{:?}", code(&[]));
    let on: Vec<_> = code(&["--handlers"])
        .iter()
        .map(|g| g["address"].clone())
        .collect();
    assert_eq!(on, ["00401141", "00401199"]);
}

/// The functions by Go's own table of them, in each of its versions, on
/// processors Ghidra reads none of it for (tests/fixtures/pclntab.S): those
/// nothing refers to, and that one never returns, by its name.
fn every_processor() {
    for cpu in ["arm", "mips", "riscv64", "386"] {
        let file = format!("pclntab_{cpu}");
        let d = json_obj("open", &gd_ok(&["open", &file, "-o", "json"]));
        assert_eq!(d["go_functions"], 6, "{cpu}: {d}");
        let of = |args: &[&str]| rows(&gd_ok(&[&["-d", file.as_str()], args].concat()));
        let mut all = of(&["fn", "ls"]);
        let named = |of: &[Json]| -> Vec<String> {
            of.iter()
                .map(|f| f["name"].as_str().unwrap().to_string())
                .collect()
        };
        // called in the middle of the last one: by its name, and where
        let inside = all.pop().unwrap();
        let quiet = "example.com/pets/cat::example.com/pets/cat.Quiet[...]";
        assert_eq!(
            inside["name"],
            format!("{quiet}_{}", inside["address"].as_str().unwrap()),
            "{cpu}"
        );
        assert_eq!(
            named(&all),
            [
                "_rt0_linux",
                "main::main.main",
                "main::main.(*Dog).Speak",
                "runtime::runtime.throw",
                "runtime::runtime.deferreturn",
                quiet
            ],
            "{cpu}"
        );
        let never = of(&["fn", "ls", "-f", "noret"]);
        assert_eq!(
            named(&never),
            ["_rt0_linux", "main::main.main", "runtime::runtime.throw"],
            "{cpu}"
        );
        let gaps = of(&["fn", "gaps", "-f", "NOT padding"]);
        assert!(gaps.is_empty(), "{cpu}, the build ID is no code: {gaps:?}");
        // where `main` goes on, had it recovered from the panic
        let on = of(&["fn", "gaps", "--handlers", "-f", "NOT padding"]);
        assert_eq!(on.len(), 1, "{cpu}: {on:?}");
    }
}
