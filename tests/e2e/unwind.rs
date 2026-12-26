//! What the unwind tables tell of functions and their parts, on each platform
//! (tests/fixtures/unwind.cpp, parts.c), and calls that never return.

use crate::harness::*;

#[test]
fn unwind() {
    subject(
        "unwind",
        &[],
        phases![
            unwound,
            unwound_arm,
            unwound_pe,
            windows,
            never_returns,
            unwound_parts,
            unwound_cold,
            unwound_pads
        ],
    );
}

/// Code the unwind tables alone name, or say the end of.
fn unwound() {
    let d = json_obj("open", &gd_ok(&["open", "unwind.so"]));
    for (k, n) in [("functions_added", 3), ("jump_tables", 1)] {
        assert_eq!(d[k], n, "{k}: {d}");
    }
    assert_eq!(d["never_return"], 1, "`die`, by one call: {d}");
    // Those with a name, `after`, `lonely`, and the last, whose entry
    // starts at the NOP before it; not the cold part of `guard`, at
    // 00101000, where only its handler goes.
    assert_eq!(
        starts("unwind"),
        [
            "00101050", "00101070", "00101090", "001010d0", "001010f0", "00101100", "00101180",
            "001011b0"
        ]
    );
    let f = json_obj("fn get", &on("unwind", &["fn", "get", "fails"]));
    assert_eq!(f["size"], 27, "up to the call of `die`: {f}");
    let f = json_obj("fn get", &on("unwind", &["fn", "get", "die"]));
    assert_eq!(f["noret"], true, "{f}");
    let c = on("unwind", &["dec", "last"]);
    assert!(
        c.contains("next(param_1 + 1)"),
        "a call through the GOT at a function's end: {c}"
    );
    all_cases("unwind");
    let gaps = |more: &[&str]| {
        let o = gd(&[&["fn", "gaps", "-d", "unwind", "-f", "NOT padding"], more].concat());
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{err}");
        (rows(&String::from_utf8_lossy(&o.stdout)), err)
    };
    let (r, err) = gaps(&[]);
    assert!(
        r.is_empty() && err.contains("2 exception handlers are left out"),
        "{r:?} {err}"
    );
    // one of them goes on in the cold part
    let (r, err) = gaps(&["--handlers"]);
    assert!(
        r.len() == 3 && r.iter().all(|x| x["handler"] == true) && !err.contains("left out"),
        "{r:?} {err}"
    );
}

/// 32-bit ARM's table: Thumb code, its constants after it, `tbb`, and a
/// veneer that jumps to a PLT entry by an address it computes.
fn unwound_arm() {
    let args = ["open", "unwind_arm.so", "--name", "thumb"];
    let d = json_obj("open", &gd_ok(&args));
    assert_eq!(d["never_return"], 1, "{d}");
    let c = on("thumb", &["dec", "fails"]);
    assert!(
        c.contains("die(\"too many\")") && !c.contains("halt"),
        "{c}"
    );
    let c = on("thumb", &["dec", "last"]);
    assert!(c.contains("next(param_1 + 1)"), "{c}");
    all_cases("thumb");
    let s = starts("thumb");
    assert!(
        s.contains(&"0002043c".into()) && s.contains(&"00020478".into()),
        "`lonely` and `after`: {s:?}"
    );
    assert!(
        !s.contains(&"000204fa".into()),
        "where the table ends, none starts: {s:?}"
    );
    assert!(
        s.contains(&"000204fc".into()),
        "the veneer that `kind` alone goes to, by a branch: {s:?}"
    );
    // A pointer to `after`, which Ghidra types by its symbol's size.
    assert_eq!(d["pointers"], 1, "{d}");
    let r = rows(&on("thumb", &["xref", "to", "0x20478"]));
    assert!(
        r.iter().any(|x| x["loc"] == "hook" && x["kind"] == "data"),
        "{r:?}"
    );
}

/// A 64-bit PE's.
fn unwound_pe() {
    let args = ["open", "unwind.dll", "--name", "pe"];
    json_obj("open", &gd_ok(&args));
    all_cases("pe");
    let f = json_obj("fn get", &on("pe", &["fn", "get", "fails"]));
    assert_eq!(f["size"], 32, "not on into its INT3: {f}");
}

/// `kind`, by a table with no check of its index, has every case and no
/// more, in the C and by `--case`.
fn all_cases(db: &str) {
    let c = on(db, &["dec", "kind"]);
    assert!(!c.contains("Could not recover"), "{db}: {c}");
    for k in 0..6 {
        assert!(c.contains(&format!("case {k}:")), "{db}: case {k}: {c}");
    }
    assert!(!c.contains("case 6:"), "{db}: {c}");
    let c = on(db, &["dec", "kind", "--case", "4"]);
    assert!(
        c.contains("0x90") && !c.contains("0x6f"),
        "{db}: one case: {c}"
    );
    // The labels Ghidra keeps the cases by are no names.
    let r = on(db, &["sym", "ls", "case_", "-o", "ids"]);
    assert_eq!(r, "", "{db}");
}

/// What a Windows program's table and padding say, on each processor: every
/// function of win.c with its size, then its imports' jumps.
fn windows() {
    let programs = [
        (
            "win_i686.dll",
            0x1000_0000,
            "1000 15, 1010 24, 1030 11, 1040 26, 1060 28, 1080 31, 10a0 24, 10c0 38, \
             10f0 19, 1110 32, 1130 19, 1150 27, 1170 15, 1180 36, 11a4 6, 11aa 6, \
             11b0 6, 11b6 6",
        ),
        (
            "win_x86_64.dll",
            0x1_8000_0000,
            "1000 11, 1010 33, 1040 17, 1060 28, 1080 29, 10a0 32, 10c0 18, 10e0 37, \
             1110 14, 1120 35, 1150 14, 1160 17, 1180 9, 1190 30, 11b0 5, 11c0 10, \
             11d0 9, 11e0 8, 11f0 13, 1200 19, 1220 36, 1250 6, 1260 6, 1270 6, \
             1280 6",
        ),
        // `split` and `other` have their parts, one behind the other, and the
        // linker's jumps, not what is between; `early` starts before its
        // entry and has a part without one. The `ret` behind `quits`' last
        // instruction is no function, nor is the one behind `hops` where
        // functions start at multiples of 8.
        (
            "win_aarch64.dll",
            0x1_8000_0000,
            "1000 16, 1010 48, 1044 24, 1060 40, 1088 56, 10c0 52, 10f4 40, 111c 52, \
             1150 12, 115c 32, 117c 12, 1188 24, 11a0 16, 11b0 60, 11d8 76, 1200 44, \
             1228 4, 122c 4, 1230 8, 1238 16, 1248 8, 1250 28, 126c 8, 12b0 12, \
             12c8 68, 130c 12, 1318 12, 1324 12, 1330 12",
        ),
        (
            "win_aligned.dll",
            0x1_8000_0000,
            "1000 16, 1010 48, 1048 24, 1068 40, 1090 56, 10c8 52, 1100 40, 1128 52, \
             1160 12, 1170 32, 1190 12, 11a0 24, 11b8 16, 11c8 60, 11f0 76, 1218 44, \
             1240 4, 1248 8, 1250 16, 1260 8, 1268 28, 1284 8, 12c8 12, 12e0 68, \
             1324 12, 1330 12, 133c 12, 1348 12",
        ),
    ];
    for (file, base, want) in programs {
        gd_ok(&["open", file]);
        let r = rows(&on(file, &["fn", "ls"]));
        let has: Vec<_> = r
            .iter()
            .map(|f| {
                let at = hex(f["address"].as_str().unwrap_or("0")) - base;
                format!("{at:x} {}", f["size"])
            })
            .collect();
        assert_eq!(has.join(", "), want, "{file}");
        // `over` and `quit`, by a jump at the end, and `quits`.
        let (ends, gaps): (&[_], _) = match file {
            "win_x86_64.dll" => (&["1c0", "1d0"], 0),
            "win_aarch64.dll" => (&["230", "238", "26c"], 1),
            "win_aligned.dll" => (&["248", "250", "284"], 2),
            _ => (&[], 0),
        };
        let mut never = vec!["stops".to_string()];
        never.extend(ends.iter().map(|at| format!("FUN_180001{at}")));
        never.push("die".into());
        assert_eq!(
            names(file, &["fn", "ls", "-f", "noret"]),
            never,
            "{file}: `note` and `trace` return"
        );
        let r = rows(&on(file, &["fn", "gaps", "-f", "not padding"]));
        assert_eq!(r.len(), gaps, "{file}: {r:?}");
    }
    // A function right behind the call that alone leads to it is one again,
    // when the code of that call was cut off and is back.
    let arm = |args: &[&str]| on("win_aarch64.dll", args);
    let functions = || arm(&["fn", "ls", "--fields", "address,size,noret"]);
    let caller = || arm(&["dec", "0x180001250", "-o", "c"]);
    let were = (functions(), caller());
    arm(&["fn", "noret", "two"]);
    assert!(!functions().contains("18000126c"), "{}", functions());
    arm(&["fn", "noret", "two", "--off"]);
    assert_eq!((functions(), caller()), were);
    // A function that ends with a jump to an import, read again after a patch
    // in another part of it.
    let traps = || {
        let of = |command: &str| on("win_x86_64.dll", &[command, "0x180001060"]);
        of("dec") + &of("dis")
    };
    let were = traps();
    on(
        "win_x86_64.dll",
        &["patch", "bytes", "0x18000107a", "52c5054ee168de01"],
    );
    on("win_x86_64.dll", &["patch", "rm", "0x18000107a"]);
    assert_eq!(traps(), were);
    // A tag on an import, which has no address in memory.
    let tag = |args: &[&str]| on("win_x86_64.dll", &[&["tag"], args].concat());
    tag(&["add", "note", "todo"]);
    let r = rows(&tag(&["ls"]));
    assert!(
        r.len() == 1 && r[0]["tags"].to_string().contains("todo"),
        "{r:?}"
    );
    let work = on("win_x86_64.dll", &["export"]);
    let line = work.lines().find(|l| l.contains("tag add")).expect(&work);
    tag(&["rm", "note"]);
    assert_eq!(rows(&tag(&["ls"])).len(), 0);
    let said = line.split(' ').skip(2).collect::<Vec<_>>();
    tag(&[&["add"], &said[..]].concat());
    assert_eq!(on("win_x86_64.dll", &["export"]), work);
    // A table with entries that end before they start, or past all code.
    let mut dll = std::fs::read(fixtures().join("win_x86_64.dll")).unwrap();
    for (start, end, wrong) in [(0x1040_u32, 0x1052_u32, 0x1000_u32), (0x1200, 0x1213, !0)] {
        let entry = [start.to_le_bytes(), end.to_le_bytes()].concat();
        let at = dll.windows(8).position(|w| w == entry).unwrap();
        dll[at + 4..at + 8].copy_from_slice(&wrong.to_le_bytes());
    }
    let file = ws().join("garbled.dll");
    std::fs::write(&file, dll).unwrap();
    gd_ok(&["open", file.to_str().unwrap()]);
    assert_eq!(starts("garbled"), starts("win_x86_64"));
    // Behind the table is one of the code for x64, at 180003000.
    gd_ok(&["open", "win_arm64x.dll"]);
    assert_eq!(
        starts("win_arm64x"),
        [
            "180001000",
            "18000100c",
            "180001020",
            "180002004",
            "180002010",
            "180002028",
            "180002054"
        ]
    );
    let c = on("win_aarch64.dll", &["dec", "0x1800011b0"]);
    assert!(
        c.contains("notes(") && !c.contains("UNRECOVERED"),
        "the part's code too: {c}"
    );
}

/// What someone says of a function's returning, by itself or in a
/// prototype: the callers' code ends at the call, or goes on, and what then
/// never returns, or does, follows; all kept by another analysis and by a
/// replay.
fn never_returns() {
    let dll = |args: &[&str]| on("win_x86_64.dll", args);
    let functions = || dll(&["fn", "ls", "--fields", "address,size,noret"]);
    let never = || names("win_x86_64.dll", &["fn", "ls", "-f", "noret"]);
    dll(&["tag", "rm", "note"]);
    let (found, none) = (functions(), dll(&["export"]));
    for says in [
        "void __noreturn note(int a)",
        "_Noreturn void note(int a)",
        "void note(int a) __attribute__((noreturn))",
        "[[noreturn]] void note(int a)",
        "__declspec(noreturn) void note(int a)",
    ] {
        dll(&["type", "apply", "note", says]);
        assert!(never().contains(&"note".to_string()), "{says}");
        dll(&["undo"]);
        assert_eq!(functions(), found, "{says}, undone");
    }

    // A prototype without it takes back what one with it said, and no more:
    // it is easily forgotten.
    let typed = |f: &str, c: &str| {
        let out = gd(&["-d", "win_x86_64.dll", "type", "apply", f, c]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{c}: {err}");
        err
    };
    typed("note", "void __noreturn note(int a)");
    let (then, work) = (functions(), dll(&["export"]));
    assert_eq!(
        work.lines().skip(1).collect::<Vec<_>>(),
        ["type apply note '__noreturn void __fastcall note(int a)'"]
    );
    let says = typed("note", "void note(int a)");
    assert!(
        says.contains("note, notes, FUN_180001200 return now"),
        "{says}"
    );
    assert_eq!(functions(), found);
    let file = ws().join("typed.gd");
    std::fs::write(&file, &work).unwrap();
    dll(&["batch", file.to_str().unwrap()]);
    assert_eq!((functions(), dll(&["export"])), (then, work));
    dll(&["fn", "noret", "note"]);
    let says = typed("note", "void note(int a)");
    assert!(
        says.contains("note never returns still") && says.contains("fn noret --off"),
        "someone said so by itself: {says}"
    );
    dll(&["undo", "-n", "5"]);
    assert_eq!(
        (functions(), dll(&["export"])),
        (found.clone(), none.clone())
    );
    let says = typed("die", "void die(void)");
    assert!(says.contains("die never returns still"), "{says}");
    typed("die", "void __noreturn die(void)");
    let says = typed("die", "void die(void)");
    assert!(says.contains("die never returns still"), "{says}");
    assert_eq!(functions(), found);
    dll(&["undo", "-n", "3"]);

    let said = json_obj("fn noret", &dll(&["fn", "noret", "note"]));
    assert!(
        said["noret"] == true && said["also"][0] == "notes" && said["also"][1] == "FUN_180001200",
        "{said}"
    );
    dll(&["fn", "noret", "die", "--off"]);
    let ends = |f: &str| json_obj("fn get", &dll(&["fn", "get", f]))["size"].clone();
    assert_eq!((ends("notes"), ends("traps")), (13.into(), 26.into()));
    assert_eq!(
        never(),
        ["stops", "notes", "FUN_1800011c0", "FUN_180001200", "note"],
        "`stops` has a trap behind the call"
    );
    let (then, work) = (functions(), dll(&["export"]));
    let lines: Vec<_> = work.lines().skip(1).collect();
    assert_eq!(lines, ["fn noret die --off", "fn noret note"]);
    gd_ok(&["open", "win_x86_64.dll", "--analyze"]);
    assert_eq!(
        (functions(), dll(&["export"])),
        (then.clone(), work.clone())
    );
    let file = ws().join("noret.gd");
    std::fs::write(&file, &work).unwrap();
    gd_ok(&["open", "win_x86_64.dll", "--fresh"]);
    assert_eq!(
        (functions(), dll(&["export"])),
        (found.clone(), none.clone())
    );
    dll(&["batch", file.to_str().unwrap()]);
    assert_eq!((functions(), dll(&["export"])), (then, work));
    dll(&["fn", "noret", "note", "--off"]);
    dll(&["fn", "noret", "die"]);
    assert_eq!((functions(), dll(&["export"])), (found, none));
}

/// A function goes as far as its entry says: past what looks like another's
/// start in it, and past the call before a trap, which may return.
fn unwound_parts() {
    let d = json_obj("open", &gd_ok(&["open", "parts.so"]));
    assert_eq!(d["functions_removed"], 1, "a case of `pick`: {d}");
    assert_eq!(
        d["jump_tables"], 2,
        "`pick`'s, and `same`'s, whose cases are one, once: {d}"
    );
    assert_eq!(
        starts("parts"),
        [
            "00101000", "00101020", "00101120", "00101130", "00101150", "00101170", "00101190",
            "001011b0", "00101220", "0010123b", "00101252", "00101254"
        ],
        "`finish`, `pick`, `traps`, `one`, `quits`, `warns`, `stops`, `holds`, `over`, `same`, `hop`, what is behind it"
    );
    assert!(d["functions_joined"].is_null(), "`hop` is one: {d}");
    let get = |f: &str| json_obj("fn get", &on("parts", &["fn", "get", f]));
    assert_eq!(get("pick")["size"], 0xfb, "with every case");
    assert_eq!(get("traps")["size"], 12, "with its trap");
    let c = on("parts", &["dec", "pick"]);
    for k in 0..7 {
        assert!(c.contains(&format!("case {k}:")), "case {k}: {c}");
    }
    let c = on("parts", &["dec", "one"]);
    assert!(c.contains("FUN_00101000(param_1 + "), "{c}");
    on("parts", &["fn", "noret", "two"]);
    let cut = on("parts", &["dec", "one"]);
    assert!(!cut.contains("FUN_00101000("), "{cut}");
    on("parts", &["fn", "noret", "two", "--off"]);
    let again = on("parts", &["dec", "one"]);
    assert_eq!(again, c, "its last jump is a call, read again too");
    let said = on("parts", &["export"]);
    assert!(!said.contains("try"), "Ghidra's comments, back: {said}");

    assert_eq!(d["never_return"], 1, "{d}");
    let never = |f: &str| get(f)["noret"] == true;
    assert!(never("gone"), "no call of it goes on");
    assert!(!never("note"), "a trap may follow what returns");
    assert!(!never("complain"), "`warns` goes on after it");
    assert_eq!(get("quits")["size"], 29, "ends at its call all the same");
    on("parts", &["fn", "noret", "complain"]);
    on("parts", &["fn", "noret", "complain", "--off"]);
    assert_eq!(get("quits")["size"], 29, "nor does it go on in `warns`");
    let r = rows(&on("parts", &["fn", "gaps", "--handlers"]));
    assert!(
        r.iter()
            .any(|x| x["handler"] == true && x["address"] == "001011fe"),
        "the unwinder's code after `gone` in `holds` stays: {r:?}"
    );
}

/// Functions in two parts, far from each other (tests/fixtures/cold.c).
fn unwound_cold() {
    gd_ok(&["open", "cold.so"]);
    assert_eq!(starts("cold"), ["001010c0", "00101180", "00101210"]);
    let r = rows(&on("cold", &["fn", "gaps", "-f", "NOT padding"]));
    assert!(r.is_empty(), "each part is in its function: {r:?}");
    for (f, says) in [
        ("sorts", "report(\"nothing\""),
        ("loads", "report(\"minus two\""),
        ("loads", "report(\"other\""),
        ("checks", "report(\"too far\""),
    ] {
        let c = on("cold", &["dec", f]);
        assert!(c.contains(says) && !c.contains("FUN_"), "{f}: {c}");
    }
    // `loads` has a variable that nothing refers to, before a patch as after.
    let of = "println(java.util.Arrays.toString(p.getFunctionManager().getFunctionAt(\
        p.getAddressFactory().getAddress(\"0x00101180\")).getLocalVariables()));";
    let variables = || on("cold", &["java", of]);
    let were = variables();
    assert!(were.contains("local_30"), "{were}");
    on("cold", &["patch", "bytes", "0x101184", "06060606"]);
    on("cold", &["patch", "rm", "0x101184"]);
    assert_eq!(variables(), were);
    // What gd set to analyse is as it was, the user's: Ghidra's default,
    // of which it stores nothing.
    let options = "var o = p.getOptions(Program.ANALYSIS_PROPERTIES); \
        println(o.getBoolean(\"Shared Return Calls.Assume Contiguous Functions Only\", true) \
        + \" \" + o.getBoolean(\"Call Convention ID\", true) \
        + \" \" + o.getInt(\"Call Convention ID.Analysis Decompiler Timeout (sec)\", 60) \
        + \" \" + o.getInt(\"Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)\", 60));";
    assert_eq!(on("cold", &["java", options]).trim(), "true true 60 60");
}

/// A function whose far part starts with where the unwinder goes, which no
/// code leads to (tests/fixtures/pads.cpp); the same with the symbols of a
/// debug file, one of them the part's.
fn unwound_pads() {
    for file in ["pads.so", "pads_sym.so"] {
        gd_ok(&["open", file]);
        let db = file.trim_end_matches(".so");
        assert_eq!(starts(db), ["001010f0", "00101190", "001011b0"], "{file}");
        let r = rows(&on(db, &["fn", "gaps", "-f", "NOT padding"]));
        assert!(r.is_empty(), "each part is in its function: {r:?}");
        let c = on(db, &["dec", "opens"]);
        assert!(
            ["(5);", "(0xf);", "(0x2d);"]
                .iter()
                .all(|call| c.contains(call)),
            "what is in the far part: {c}"
        );
    }
    let r = on("pads_sym", &["sym", "ls", "cold"]);
    assert!(
        r.contains("opens"),
        "the debug file's symbols are read: {r}"
    );
}
