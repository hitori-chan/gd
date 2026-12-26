//! What Ghidra's loaders and analysis leave undone on targets of all kinds
//! (tests/fixtures/ports.c), code nothing refers to, and what the unwind
//! tables tell of it (tests/fixtures/unwind.cpp, parts.c, tails.cpp).

use serde_json::{Value as Json, json};

use crate::harness::*;

#[test]
fn ports() {
    subject(
        "ports",
        &[],
        phases![
            relocations,
            got_loads,
            split,
            pointed_to,
            by_words,
            stubs,
            unread,
            alone,
            unwound,
            unwound_arm,
            unwound_pe,
            windows,
            never_returns,
            unwound_parts,
            read_again,
            kept_behind,
            patched_ways,
            patched_parts,
            patched_slots,
            unwound_cold,
            unwound_pads,
            threaded,
            checked,
            unchecked,
            crash,
            tails,
            tails_mips,
            tails_ppc64,
            vectors,
            registers,
            registers_behind_ram,
            miswritten,
            fatal,
            linux,
            linked,
            variants,
            undefined,
            prefixed,
            btf
        ],
    );
}

/// An object file's relocations Ghidra's loader doesn't apply: gd does what
/// the format says all about, and names the rest.
fn relocations() {
    // clang relocates a COFF object's tables and strings against sections.
    let d = json_obj("open", &gd_ok(&["open", "ports.obj", "--name", "coff"]));
    assert_eq!(d["relocations_applied"], 26, "{d}");
    let c = on("coff", &["dec", "cases"]);
    assert!(
        c.contains("case 0xc:") && c.contains("elsewhere(uVar1"),
        "the switch's table: {c}"
    );
    let info = |db: &str| json_obj("info", &on(db, &["info"]));
    assert!(
        info("coff").get("relocations_left").is_none(),
        "{}",
        info("coff")
    );

    // i386 position-independent code: its data at an offset from the GOT.
    let d = json_obj("open", &gd_ok(&["open", "ports_x86.o", "--name", "i386"]));
    assert_eq!(d["relocations_applied"], 21, "{d}");
    let c = on("i386", &["dec", "pick", "call_nine"]);
    assert!(
        c.contains("(table + (param_1 & 3) * 4)") && c.contains("nine(param_1,2,3,4,5,6,7,8,0x99)"),
        "a global and constants: {c}"
    );
    assert_eq!(
        on("i386", &["patch", "ls"]),
        "",
        "what a loader writes is no patch"
    );
    // one over a relocation: it stays when the analysis runs again, gives way
    // to what the loader wrote, and `export` says what it is worth
    let bytes = || on("i386", &["mem", "read", "pick+0x6", "6"]);
    let loaded = bytes();
    on("i386", &["patch", "bytes", "pick+0x7", "c1 44 33 22 11"]);
    let mine = on("i386", &["patch", "ls"]);
    let r = first_row(&mine);
    assert!(
        r["loc"] == "pick+0x7" && r["patched"] == "c1 44 33 22 11",
        "{mine}"
    );
    gd_ok(&["open", "i386", "--analyze"]);
    assert_eq!(on("i386", &["patch", "ls"]), mine);
    let file = ws().join("patched.o");
    let out = gd(&["-d", "i386", "patch", "export", file.to_str().unwrap()]);
    let note = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        note.contains("over relocations") && note.contains("pick+0x7"),
        "{note}"
    );
    let offset = hex(r["file_offset"].as_str().unwrap()) as usize;
    assert_eq!(
        std::fs::read(&file).unwrap()[offset..][..5],
        [0xc1, 0x44, 0x33, 0x22, 0x11]
    );
    on("i386", &["patch", "rm", "pick+0x7"]);
    assert_eq!(
        (bytes(), on("i386", &["patch", "ls"])),
        (loaded, String::new())
    );
    let map = rows(&on("i386", &["mem", "map"]));
    let comment = map.iter().find(|b| b["name"] == ".comment").unwrap();
    let at = comment["start"].as_str().unwrap();
    assert!(
        at.contains("::") && on("i386", &["mem", "read", at]).contains("clang"),
        "a section that isn't loaded, by the address the map has: {at}"
    );
    let d = json_obj(
        "open",
        &gd_ok(&["open", "ports_x86.o", "--name", "raw386", "--no-recover"]),
    );
    assert!(d.get("relocations_applied").is_none(), "{d}");
    assert_eq!(
        info("raw386")["relocations_left"]["R_386_GOTOFF"],
        10,
        "{}",
        info("raw386")
    );

    let o = gd(&["open", "ports_la64.o", "--name", "la64"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success()
            && err.contains("10 relocations Ghidra can't apply (R_LARCH_32_PCREL 7, R_LARCH_B21 2"),
        "those left, by type: {err}"
    );
    assert_eq!(info("la64")["relocations_left"]["R_LARCH_B21"], 2);
    let c = on("la64", &["dis", "cases"]);
    assert!(
        c.contains("not applied: R_LARCH_B16 .L0"),
        "dis marks the instruction: {c}"
    );
}

/// Object files' reads of the GOT they don't have yet, by five loaders'
/// ways to leave them wrong (tests/fixtures/got.c).
fn got_loads() {
    for (file, applied) in [
        ("a64", 8),
        ("rv64", 22), // 12 of the unwind tables
        ("arm", 10),
        ("mac", 3),
        ("mac64", 3),
    ] {
        let d = json_obj("open", &gd_ok(&["open", &format!("got_{file}.o")]));
        assert_eq!(d["relocations_applied"], applied, "{file}: {d}");
        let db = format!("got_{file}");
        // Mach-O's objects start at address 0, where the C has numbers for
        // what lies low; their names have an underscore, which nobody types.
        let mac = file.starts_with("mac");
        let c = |f: &str| {
            let c = on(&db, &["dec", f]);
            c.replace("&_far", "&far").replace("_odd =", "odd =")
        };
        for (f, says) in [
            ("pfar", "return &far_c;"),
            ("rfar", "(&far_int + "),
            ("wodd", "  odd = param_1;"),
            ("pword", "return &word;"),
            ("isodd", "param_1 == &odd;"),
            ("pext", "return ext_fn;"),
        ] {
            if !mac || !says.contains("word") && !says.contains("&odd") && !says.contains("ext_fn")
            {
                let c = c(f);
                assert!(c.contains(says), "{file}: {f}: {c}");
            }
        }
        // It is one jump, with a relocation, at the end of the section.
        json_obj("fn get", &on(&db, &["fn", "get", "callext"]));
        assert_eq!(on(&db, &["patch", "ls"]), "", "{file}: no patch");
    }
}

/// 32-bit x86's `call next; pop eax` at a function's start.
fn split() {
    let d = json_obj("open", &gd_ok(&["open", "ports_x86.so", "--name", "x86"]));
    assert_eq!(d["functions_joined"], 2, "{d}");
    let f = json_obj("fn get", &on("x86", &["fn", "get", "pick"]));
    assert!(
        f["size"] == 29 && f.get("thunk").is_none(),
        "all of it, and no stub: {f}"
    );
    // Its global, and one of a function that adds to what the GOT holds.
    let r = rows(&on("x86", &["xref", "to", "table"]));
    let of = |f: &str| r.iter().filter(|x| fname(x) == f).collect::<Vec<_>>();
    assert!(
        matches!(of("pick")[..], [x] if x.get("via").is_none()),
        "the use, not the load before it: {r:?}"
    );
    let slot = r.iter().find(|x| fname(x).starts_with("PTR_table"));
    assert!(
        matches!(of("past")[..], [x] if Some(&x["via"]) == slot.map(|s| &s["from"])),
        "by way of the GOT: {r:?}"
    );
}

/// Functions a relocated pointer alone reaches, one of them taken into the
/// function that jumps to it.
fn pointed_to() {
    let d = json_obj("open", &gd_ok(&["open", "ports_arm.so", "--name", "arm"]));
    assert_eq!(d["functions_added"], 5, "with `lonely`: {d}");
    for table in ["ops", "hooks"] {
        let r = rows(&on("arm", &["mem", "read", table, "--as", "ptr"]));
        let target = r[0]["target"].as_str().unwrap_or_default();
        assert!(
            target.starts_with("FUN_") && !target.contains('+'),
            "{table} holds a function: {r:?}"
        );
    }
    // A switch whose default is a jump to an import's stub: the stub keeps
    // the import's name, not the case's.
    let names = on("arm", &["fn", "ls", "-o", "ids", "--fields", "name"]);
    assert!(!names.contains("switchD_"), "{names}");
    let c = on("arm", &["dec", "cases"]);
    assert!(c.contains("elsewhere(0x7a,5)"), "{c}");
}

/// Without relocations or unwind tables, only words in the data say where a
/// function is: three in a row, or one behind the end of another. A switch's
/// cases, labels and addresses inside functions are none.
fn by_words() {
    // Each of tables.c, in its order, with its size: `pick`'s and `mixed`'s
    // without the table in them (Thumb), or the words behind them (PowerPC);
    // of `interpret` what comes before the first of its labels.
    let programs = [
        (
            "tables_thumb",
            "20168 6, 2016e 66, 201b0 20, 201c4 12, 201d0 62, 20218 8, \
             20220 32, 20240 18, 20252 90, 202ac 124, 2032e 78",
        ),
        (
            "tables_x64",
            "201290 6, 2012a0 158, 201340 18, 201358 7, 201360 79, 2013b0 4, \
             2013c0 31, 2013e0 14, 2013f0 15, 201460 108, 2014d0 79",
        ),
        (
            "tables_mips",
            "201f0 12, 201fc 96, 2025c 32, 2027c 16, 2028c 156, 20328 16, \
             20338 104, 203a0 28, 203bc 32, 20488 204, 20554 160",
        ),
        (
            "tables_ppc64",
            "100101d0 12, 100101f0 336, 10010350 36, 10010380 20, 100103a0 180, \
             10010460 20, 10010480 52, 100104c0 28, 100104f0 44, 100105d0 200, \
             100106b0 184",
        ),
        // Their table is right behind a switch's.
        (
            "tables_x86",
            "401160 10, 401170 173, 401220 22, 401240 10, 401250 89, 4012b0 8, \
             4012b8 8, 4012c0 17, 4012e0 19, 401350 106, 4013c0 88",
        ),
        // The one a word alone names is behind the constant of another, and
        // behind what lld fills Thumb code with.
        (
            "tables_arm",
            "2014c 12, 20158 76, 201a8 32, 201c8 12, 201d8 108, 20268 24, \
             20280 16, 20294 24, 202b0 120, 20330 144, 203e0 104",
        ),
        (
            "tables_thumb1",
            "2014c 6, 20154 40, 20180 18, 20198 6, 201a4 70, 201f4 14, \
             20202 4, 20208 10, 2021c 12, 20278 94, 202e0 56",
        ),
    ];
    for (file, want) in programs {
        gd_ok(&["open", file]);
        let got: Vec<String> = rows(&on(file, &["fn", "ls"]))
            .iter()
            .map(|f| {
                let at = f["address"].as_str().unwrap_or_default();
                format!("{} {}", at.trim_start_matches('0'), f["size"])
            })
            .collect();
        assert_eq!(got.join(", "), want, "{file}");
        // Behind a table whose last byte is a `$` (MIPS).
        let r = rows(&on(file, &["str", "ls"]));
        assert!(
            ["tables_x86", "tables_arm", "tables_thumb1"].contains(&file)
                || matches!(&r[..], [s] if s["value"] == "hello, world of text"),
            "{file}: {r:?}"
        );
    }
    // As a raw image: a table's jump may not be read as code yet, and its
    // cases are no functions all the same.
    open_raw("tables_x64", "raw");
    let all = starts("tables_x64");
    assert_eq!(starts("raw"), all);
    gd_ok(&["open", "raw", "--analyze"]);
    assert_eq!(starts("raw"), all, "analysed again");
    // The jump's limit says where they end: a table of functions follows.
    open_raw("behind", "behind");
    assert_eq!(
        starts("behind"),
        ["00201200", "00201210", "00201220", "00201230", "00201240"]
    );

    // A store of a part of a word, which Ghidra describes by a read of it.
    let r = rows(&on("tables_mips", &["fn", "mem", "0x20338"]));
    assert!(
        r.len() == 11 && r.iter().all(|x| x["kind"] == "store"),
        "{r:?}"
    );
    // A call is written over with its delay slot, and both are back after.
    let code = || on("tables_mips", &["dis", "0x202d8", "-n", "8", "-o", "jsonl"]);
    let were = code();
    on("tables_mips", &["patch", "nop", "0x202e0"]);
    let r = rows(&code());
    assert!(r.len() == 8 && r[2]["mnemonic"] == "nop", "{r:?}");
    on("tables_mips", &["patch", "rm", "0x202e0"]);
    assert_eq!(code(), were);
}

/// What a 64-bit ELF program has in memory, and where that starts.
fn loaded(file: &std::path::Path) -> (Vec<u8>, u64) {
    let elf = std::fs::read(file).unwrap();
    let word = |at: usize| u64::from_le_bytes(elf[at..at + 8].try_into().unwrap());
    let segments: Vec<_> = (0..usize::from(elf[56]))
        .map(|i| usize::try_from(word(32)).unwrap() + i * 56)
        .filter(|&h| elf[h] == 1) // PT_LOAD
        .map(|h| (word(h + 8), word(h + 16), word(h + 32)))
        .collect();
    let base = segments[0].1;
    let mut image = Vec::new();
    for (from, to, size) in segments {
        let [from, to, size] = [from, to - base, size].map(|n| usize::try_from(n).unwrap());
        image.resize(to, 0);
        image.extend_from_slice(&elf[from..from + size]);
    }
    (image, base)
}

/// `file`, an ELF program, as the image it has in memory.
fn open_raw(file: &str, name: &str) {
    let (image, base) = loaded(&fixtures().join(file));
    let bin = ws().join(format!("{name}.bin"));
    std::fs::write(&bin, image).unwrap();
    gd_ok(&[
        "open",
        bin.to_str().unwrap(),
        "--name",
        name,
        "--language",
        "x86:LE:64:default:gcc",
        "--base",
        &format!("{base:#x}"),
    ]);
}

/// RISC-V's import stubs link a register no function returns through; what
/// calls reach through any.
fn stubs() {
    let d = json_obj("open", &gd_ok(&["open", "ports_rv64.so", "--name", "rv64"]));
    assert_eq!(d["import_stubs"], 2, "{d}");
    let c = on("rv64", &["dec", "call_nine"]);
    assert!(
        c.contains("nine(param_1,2,3,4,5,6,7,8,0x99)"),
        "a call through a stub: {c}"
    );
    let r = rows(&on("rv64", &["find", "calls", "elsewhere"]));
    assert!(r.len() >= 10, "calls of the import: {r:?}");
    // A call of a function here by its stub is a call of the function.
    for db in ["x86", "arm", "rv64"] {
        let r = rows(&on(db, &["cg", "callees", "call_nine", "--depth", "2"]));
        let nine = json_obj("fn get", &on(db, &["fn", "get", "nine"]));
        assert!(
            r.len() == 2
                && r[0]["address"] == nine["address"]
                && r[1]["name"] == "elsewhere"
                && r[1]["parent"] == "nine",
            "{db}: {nine} {r:?}"
        );
    }
    // A stub only tail calls reach is a function, not a part of the first.
    gd_ok(&["open", "offsets_riscv64.so"]);
    let r = rows(&on("offsets_riscv64", &["find", "calls", "memset"]));
    let mut by: Vec<&str> = r.iter().map(fname).collect();
    by.sort_unstable();
    assert_eq!(by, ["set_call", "zero_in"], "{r:?}");
    // One of several address spaces, the default one, goes without saying.
    let r = rows(&on("rv64", &["fn", "ls", "-f", "name = pick"]));
    assert_eq!(r[0]["address"], "00101664", "{r:?}");
    // Nor when Ghidra followed constants meanwhile, for the code behind.
    on("rv64", &["sym", "rm", "nine"]);
    on("rv64", &["fn", "noret", "0x1016a0"]);
    let said = json_obj(
        "fn noret",
        &on("rv64", &["fn", "noret", "0x1016a0", "--off"]),
    );
    assert_eq!(said["function"], "FUN_001016a0", "{said}");
    on("rv64", &["undo", "-n", "3"]);
}

/// Code nothing refers to: a function where all around it says so. What
/// doesn't look like one for sure stays bytes: `fn gaps` reads it all the
/// same, and `fn create` makes a function of it.
fn unread() {
    let gaps = |db: &str| rows(&on(db, &["fn", "gaps", "-f", "NOT padding"]));
    for db in ["x86", "rv64"] {
        assert!(gaps(db).is_empty(), "{db}: {:?}", gaps(db));
    }
    assert!(gaps("arm").is_empty(), "no half of a stub");
    // `lonely`: made once, and not again once it was removed.
    let at = "000114f8";
    let c = on("arm", &["dec", at]);
    assert!(c.contains("while") || c.contains("do {"), "{c}");
    on("arm", &["fn", "rm", at]);
    gd_ok(&["open", "arm", "--analyze"]);
    let r = gaps("arm");
    assert!(r.len() == 1 && r[0]["address"] == at, "{r:?}");
    on("arm", &["fn", "create", at]);
    let f = json_obj("fn get", &on("arm", &["fn", "get", at]));
    assert_eq!(f["size"], r[0]["size"], "{f}");
}

fn starts(db: &str) -> Vec<String> {
    rows(&on(db, &["fn", "ls"]))
        .iter()
        .map(|f| f["address"].as_str().unwrap_or_default().to_string())
        .collect()
}

fn names(db: &str, args: &[&str]) -> Vec<String> {
    rows(&on(db, args))
        .iter()
        .map(|f| f["name"].as_str().unwrap_or_default().to_string())
        .collect()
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

/// Functions nothing refers to and no table names, told by what is around
/// them: right behind the end of one, up to an end of their own.
fn alone() {
    let gaps = |db: &str| rows(&on(db, &["fn", "gaps", "-f", "NOT padding"]));
    // `first` at 00201170, `none` and `hangs` of one instruction. An exception's
    // handler, cases of a jump to a sum, and an interpreter's labels aren't,
    // nor is what may be one of those: `last`.
    let d = json_obj("open", &gd_ok(&["open", "alone"]));
    assert_eq!(d["functions_added"], 3, "{d}");
    assert_eq!(d["never_return"], 1, "`hangs`: {d}");
    assert_eq!(
        starts("alone"),
        [
            "00201120", "00201140", "00201170", "00201180", "00201190", "002011a0", "002011b0",
            "002011c0", "00201230"
        ]
    );
    let r = gaps("alone");
    assert_eq!(
        r.iter().map(|g| &g["address"]).collect::<Vec<_>>(),
        [
            "00201160", "002011e0", "00201200", "00201220", "00201240", "00201250", "00201260",
            "00201270"
        ]
    );
    // `last`, of bytes nobody read.
    assert_eq!(r[7]["undefined"], true, "{r:?}");
    on("alone", &["fn", "create", "00201270"]);
    let c = on("alone", &["dec", "00201270"]);
    assert!(c.contains("return *(undefined4 *)(param_1 + 4)"), "{c}");

    // ARM: returns that load the PC, constants behind a function with a jump
    // to itself before them; numbers that are addresses of code by chance.
    // PowerPC: a prologue behind a call for more stack, which Ghidra takes
    // for a function, and an end at a call, a `nop` and zeros.
    for (db, added, want) in [
        (
            "alone_arm",
            3,
            &[
                "000200cc", "000200dc", "000200f8", "0002010c", "00020128", "00020134",
            ][..],
        ),
        (
            "alone_ppc64",
            2,
            &["10010160", "10010180", "100101c0", "100101d0", "100101f0"],
        ),
    ] {
        let d = json_obj("open", &gd_ok(&["open", db]));
        assert_eq!(d["functions_added"], added, "{db}: {d}");
        assert_eq!(starts(db), want, "{db}");
    }
    // `*(int *)0 = 0`, as Go ends what never returns: nothing gets to the
    // return behind it.
    let f = json_obj("fn get", &on("alone_arm", &["fn", "get", "0x20134"]));
    assert_eq!(f["noret"], true, "{f}");
    assert!(gaps("alone_arm").is_empty(), "{:?}", gaps("alone_arm"));
    // Behind bytes that are no code, where only code before them leads.
    let r = gaps("alone_ppc64");
    assert!(r.len() == 1 && r[0]["address"] == "10010218", "{r:?}");
    let f = json_obj("fn get", &on("alone_ppc64", &["fn", "get", "0x10010180"]));
    assert_eq!(f["size"], 64, "with its prologue: {f}");
    let f = json_obj("fn get", &on("alone_ppc64", &["fn", "get", "0x100101d0"]));
    assert_eq!(f["noret"], true, "{f}");

    // An image that ends where the address space does, as a PC's boot ROM:
    // `xor eax, eax; mov [eax], eax; ret`, which is known and never gets to
    // its return, and four `mov eax, [esp + 4]; add eax, N; ret`.
    let mut image = vec![0x31, 0xc0, 0x89, 0x00, 0xc3, 0x90, 0x90, 0x90];
    image.extend([0x90; 8]);
    for n in [3, 4, 5, 6] {
        image.extend([0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, n, 0xc3]);
        image.extend([0x90; 8]);
    }
    let bin = ws().join("top.bin");
    std::fs::write(&bin, image).unwrap();
    gd_ok(&[
        "open",
        "top.bin",
        "--name",
        "top",
        "--language",
        "x86:LE:32:default",
        "--base",
        "0xffffffb0",
    ]);
    on("top", &["fn", "create", "0xffffffb0"]);
    gd_ok(&["open", "top", "--analyze"]);
    assert_eq!(
        starts("top"),
        ["ffffffb0", "ffffffc0", "ffffffd0", "ffffffe0", "fffffff0"]
    );
    let f = json_obj("fn get", &on("top", &["fn", "get", "0xffffffb0"]));
    assert_eq!(f["noret"], true, "{f}");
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

/// Interpreters: a jump to the next instruction's code behind each, by a
/// table gd reads or Ghidra does, or one jump each goes back to. All cases
/// are there, but Ghidra's constant propagation isn't to come to each by
/// each: its memory ends with a real one's.
fn threaded() {
    for (file, cases, jumps, read, size) in [
        ("threaded_x64", 70, 70, 70, 1267),
        ("threaded_masked", 64, 64, 0, 1351),
        ("threaded_looped", 64, 1, 0, 851),
    ] {
        let d = json_obj("open", &gd_ok(&["open", file]));
        assert_eq!(d["jump_tables"].as_u64().unwrap_or(0), read, "{d}");
        let r = rows(&on(file, &["fn", "ls"]));
        assert!(r.len() == 2 && r[0]["size"] == size, "{r:?}");
        let code = rows(&on(file, &["dis", "0x401000", "-n", "9", "-o", "jsonl"]));
        let jump = code.iter().find(|i| i["mnemonic"] == "JMP").unwrap();
        assert_eq!(jump["refs"].as_array().map(Vec::len), Some(cases), "{file}");
        // the second instruction's code
        let second = &jump["refs"][1];
        let name = second["name"].as_str().unwrap_or_default();
        assert!(!name.contains("override"), "{file}: {second}");
        let to = second["to"].as_str().unwrap_or_default();
        let r = rows(&on(file, &["xref", "to", to]));
        assert!(
            r.len() == jumps && r.iter().all(|x| x["kind"] == "computed_jump"),
            "{file}: {r:?}"
        );
        let count = format!(
            "int n = 0; for (var r : p.getReferenceManager().getReferencesTo(p.getImageBase().getNewAddress(0x{to}L))) \
             if (r.getReferenceType().isComputed()) n++; n"
        );
        let followed = u8::from(jumps > 1).to_string();
        assert_eq!(on(file, &["java", &count]).trim(), followed, "{file}");
    }
    // What the code before the loop knows reaches every case: its word.
    for n in 1..64 {
        let word = format!("{:#x}", 0x402104 + 4 * n);
        let r = rows(&on("threaded_looped", &["xref", "to", &word]));
        assert!(r.len() == 1 && r[0]["kind"] == "read", "{word}: {r:?}");
    }
    // Behind a call that never returns, with NOPs between, they are out of
    // the way of the decompiler, and back, one by another, once it does.
    let x64 = |args: &[&str]| on("threaded_x64", args);
    let all = || [&["dec", "0x401000"][..], &["fn", "ls"], &["export"]].map(x64);
    x64(&["fn", "noret", "entry", "--off"]);
    x64(&["patch", "asm", "0x401000", "CALL 0x4014f3"]);
    let were = all();
    let switches = |c: &str| c.matches("switch(").count();
    assert_eq!(switches(&were[0]), 70);
    x64(&["fn", "noret", "entry"]);
    assert_eq!(switches(&x64(&["dec", "0x401000"])), 0);
    x64(&["fn", "noret", "entry", "--off"]);
    assert!(all() == were, "{}", x64(&["fn", "ls"]));
    // Nor do they go with the function, once it is there again.
    x64(&["fn", "rm", "0x401000"]);
    x64(&["fn", "create", "0x401000"]);
    assert!(x64(&["dec", "0x401000"]) == were[0]);
}

/// A program's first 64 KB are never there under an operating system: a write
/// there is a crash, and no device. A read at -6 is one of an error number,
/// and its 8 bytes end past the last address.
fn crash() {
    let d = json_obj("open", &gd_ok(&["open", "crash"]));
    assert_eq!(d["registers"], 1, "{d}");
    let map = rows(&on("crash", &["mem", "map"]));
    let io: Vec<_> = map.iter().filter(|b| b["volatile"] == true).collect();
    assert!(io.len() == 1 && io[0]["start"] == "feed0000", "{io:?}");
}

/// An index known to be in range isn't checked. With no unwind tables, the
/// symbols say which entries lead into the function: `five`'s table is right
/// behind `six`'s, and is the file's last.
fn unchecked() {
    let d = json_obj("open", &gd_ok(&["open", "unchecked"]));
    assert_eq!(d["jump_tables"], 2, "{d}");
    for (f, from, cases) in [("six", 1001, 6), ("five", 2001, 5)] {
        let c = on("unchecked", &["dec", f, "-o", "c"]);
        for v in from..from + cases {
            assert!(c.contains(&format!("{v:#x}")), "{f}: {v:#x}: {c}");
        }
        let in_it = |name: &Json| name.as_str().unwrap().starts_with(&format!("{f}+"));
        let code = rows(&on("unchecked", &["dis", f, "-o", "jsonl"]));
        let jump = code.iter().find(|i| i["mnemonic"] == "JMP").unwrap();
        let to = jump["refs"]
            .as_array()
            .map_or(0, |r| r.iter().filter(|x| in_it(&x["name"])).count());
        assert_eq!(to, cases, "{f}: {jump}");
    }
}

/// Unoptimised code: the index checked goes through the stack to the table.
/// With no unwind tables, the check is what says how long that is.
fn checked() {
    let d = json_obj("open", &gd_ok(&["open", "checked.o"]));
    assert_eq!(d["jump_tables"], 2, "{d}");
    for (f, values) in [
        ("from_one", [1, 2, 3, 4, 5, 6, 9]),
        ("of_a_byte", [7, 8, 9, 10, 11, 12, 14]),
    ] {
        let c = on("checked", &["dec", f, "-o", "c"]);
        for v in values {
            assert!(
                c.contains(&format!("+ {:#x})", v * 3)) || c.contains(&format!("+ {})", v * 3)),
                "{f}: case {v}: {c}"
            );
        }
    }
}

/// A 64-bit PE's.
fn unwound_pe() {
    let args = ["open", "unwind.dll", "--name", "pe"];
    json_obj("open", &gd_ok(&args));
    all_cases("pe");
    let f = json_obj("fn get", &on("pe", &["fn", "get", "fails"]));
    assert_eq!(f["size"], 32, "not on into its INT3: {f}");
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

/// Code a call no longer ends is read again as the import had it: with its
/// references, the cases of its switch, what is on the stack, and the
/// functions only it calls; Thumb as Thumb, and MIPS's table of pointers
/// with their names (tests/fixtures/again.c).
fn read_again() {
    for (file, name) in [
        ("again_aarch64.o", "again"),
        ("again_thumb.o", "again_thumb"),
        ("again_mips.o", "again_mips"),
    ] {
        gd_ok(&["open", file, "--name", name]);
        let again = |args: &[&str]| on(name, args);
        let all = || {
            [
                again(&["dis", "f"]),
                again(&["xref", "from", "f"]),
                again(&["fn", "ls", "--fields", "address,size,name"]),
                again(&["mem", "data"]),
            ]
            .join("\n")
        };
        let were = all();
        assert!(were.contains("behind"), "{file}: {were}");
        let d = json_obj("fn noret", &again(&["fn", "noret", "note"]));
        assert_eq!(d["also"], json!(["f"]), "{file}: {d}");
        assert!(all().lines().count() < were.lines().count(), "{file}");
        again(&["fn", "noret", "note", "--off"]);
        assert_eq!(all(), were, "{file}");
    }
    assert!(on("again", &["dis", "f"]).contains("local_"));

    // RISC-V's call at a function's end, by a register (last.c)
    gd_ok(&["open", "last_riscv64.o", "--name", "last"]);
    let c = on("last", &["dec", "ends"]);
    assert!(c.contains("last(p") || c.contains("last(param_1"), "{c}");
    on("last", &["fn", "noret", "may"]);
    on("last", &["fn", "noret", "may", "--off"]);
    assert_eq!(on("last", &["dec", "ends"]), c);
}

/// What someone set in the code behind a call stays when that goes, and
/// `--off` has the rest as it was, but for a function they removed
/// (tests/fixtures/kept.c).
fn kept_behind() {
    gd_ok(&["open", "kept.so"]);
    let kept = |args: &[&str]| on("kept", args);
    let (plain, gone, rare) = ("00101122", "00101135", "00101109");
    let local = kept(&["lvar", "ls", "f"]);
    assert!(local.contains("local_34"), "{local}");
    for args in [
        &["lvar", "cmt", "f", "local_34", "the room"][..],
        &["tag", "add", "0x1011bb", "todo"],
        &["cmt", "set", "0x10118c", "behind"],
        &["type", "apply", "0x102040", "int[4]"],
        &["fn", "rm", gone],
    ] {
        kept(args);
    }
    let set = || kept(&["export"]);
    let all = || {
        [
            kept(&["dis", "f"]),
            kept(&["lvar", "ls", "f"]),
            kept(&["fn", "ls", "--fields", "address,size,name"]),
            set(),
        ]
        .join("\n")
    };
    let were = all();
    kept(&["fn", "noret", "note"]);
    let found = starts("kept");
    assert!(
        !found.iter().any(|a| a == plain || a == rare),
        "only the code behind the call leads to them: {found:?}"
    );
    let now = set();
    for said in ["todo", "behind", "'int[4]'", "fn rm 0x00101135"] {
        assert!(now.contains(said), "{said}: {now}");
    }
    kept(&["fn", "noret", "note", "--off"]);
    assert_eq!(all(), were);

    // `f` never returns as `note` doesn't; and by itself, once it is said
    let never = || json_obj("fn get", &kept(&["fn", "get", "f"]))["noret"] == true;
    kept(&["fn", "noret", "note"]);
    assert!(never() && !set().contains("fn noret 0x00101168"));
    kept(&["fn", "noret", "f"]);
    assert!(set().contains("fn noret 0x00101168"), "{}", set());
    kept(&["fn", "noret", "note", "--off"]);
    assert!(never());
    kept(&["fn", "noret", "f", "--off"]);
    assert_eq!(all(), were);

    // With a NOP right behind each call, no function is made of what follows.
    let coff = |args: &[&str]| on("coff", args);
    let there = coff(&["fn", "ls"]);
    coff(&["fn", "noret", "elsewhere"]);
    let short = coff(&["fn", "ls", "--fields", "name"]);
    assert!(
        short.contains("first") && !short.contains("FUN_"),
        "{short}"
    );
    coff(&["fn", "noret", "elsewhere", "--off"]);
    assert_eq!(coff(&["fn", "ls"]), there);

    // In any order: what is said of `f` holds, whatever is said of what it
    // calls, and taken back it leaves nothing.
    let (noted, said, not) = (
        "fn noret 0x0010115e",
        "fn noret 0x00101168",
        "fn noret 0x00101168 --off",
    );
    let told = || -> Vec<String> {
        let all = set();
        all.lines()
            .filter(|l| l.contains("noret"))
            .map(String::from)
            .collect()
    };
    for order in [
        &[
            ("f", vec![said]),
            ("note", vec![noted, said]),
            ("f --off", vec![noted, not]),
            ("note --off", vec![]),
        ][..],
        &[
            ("note", vec![noted]),
            ("f --off", vec![noted, not]),
            ("f", vec![noted]),
            ("note --off", vec![]),
        ],
        &[
            ("0x101148", vec!["fn noret 0x00101148"]),
            ("f --off", vec!["fn noret 0x00101148", not]),
            ("note", vec!["fn noret 0x00101148", noted, not]),
            ("note --off", vec!["fn noret 0x00101148", not]),
            ("0x101148 --off", vec![]),
        ],
    ] {
        for (say, left) in order {
            let args: Vec<_> = ["fn", "noret"].into_iter().chain(say.split(' ')).collect();
            kept(&args);
            assert_eq!(told(), *left, "{say}, of {order:?}");
        }
        assert_eq!(all(), were, "{order:?}");
    }

    // A function someone made of the code behind the call is no other: `f`
    // runs on into it.
    kept(&["fn", "noret", "note"]);
    kept(&["fn", "create", "0x10117d"]);
    assert!(!kept(&["dec", "f"]).contains("FUN_00101122("));
    kept(&["fn", "noret", "note", "--off"]);
    assert!(kept(&["dec", "f"]).contains("FUN_00101122("));
}

/// A function is the code it runs, whatever a patch makes of that, and is
/// what it was with the file's bytes back: patches, `fn noret`, and functions
/// removed, in any order (tests/fixtures/kept.c).
fn patched_ways() {
    gd_ok(&["open", "kept.so", "--name", "ways"]);
    let ways = |args: &[&str]| on("ways", args);
    let run = |line: &str| -> String {
        let out = gd(&["-d", "ways"]
            .into_iter()
            .chain(line.split(' '))
            .collect::<Vec<_>>());
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{line}: {err}");
        err
    };
    let get = |f: &str| json_obj("fn get", &ways(&["fn", "get", f]));
    let all = || {
        [
            ways(&["dis", "f"]),
            ways(&["xref", "from", "f"]),
            ways(&["lvar", "ls", "f"]),
            ways(&["fn", "ls", "--fields", "address,size,name,noret,thunk"]),
            ways(&["export"]),
        ]
        .join("\n")
    };
    let were = all();
    let (ends, goes) = ("fn noret note", "fn noret note --off");
    for order in [
        // in the code behind the call
        &["patch nop 0x10117d", ends, "patch rm 0x10117d", goes][..],
        &["patch bytes 0x10117d c3", ends, "patch rm 0x10117d", goes],
        &[ends, "patch bytes 0x1011a6 9090", goes, "patch rm 0x1011a6"],
        // past some of it, and where the switch's table is
        &["patch bytes 0x10117d eb06", ends, goes, "patch rm 0x10117d"],
        &["patch nop 0x1011c9", ends, goes, "patch rm 0x1011c9"],
        // one that so runs on into the next function; and one that so goes
        // into the middle of an instruction behind the call
        &[
            "patch bytes 0x10112b f7b8e80f1256b043",
            ends,
            goes,
            "patch rm 0x10112b",
        ],
        &[
            "fn noret 0x101122",
            "patch bytes 0x101122 0ccb796a",
            "fn noret 0x101122 --off",
            "patch rm 0x101122",
        ],
        // right behind the call, of code that is none by then
        &[ends, "patch bytes 0x10117d 0606", goes, "patch rm 0x10117d"],
        // in two cases of the switch, which Ghidra so doesn't find
        &[
            ends,
            "patch bytes 0x1011f0 c15c74d0",
            "patch bytes 0x1011fd 4036c9b7",
            goes,
            "patch rm 0x1011f0",
            "patch rm 0x1011fd",
        ],
        // the stack is another without its `sub rsp`
        &[
            "fn noret 0x101135",
            "patch nop 0x10116b",
            "fn noret 0x101135 --off",
            "patch rm 0x10116b",
        ],
        // what refers to the stack, in no function meanwhile
        &[
            "patch nop 0x10117d",
            "fn rm f",
            "patch rm 0x10117d",
            "fn create 0x101168",
        ],
        &["fn rm f", ends, goes, "fn create 0x101168"],
        &["fn rm note", "fn create 0x10115e"],
        &["fn create 0x1011e7", "fn rm 0x1011e7"],
    ] {
        for line in order {
            run(line);
        }
        assert_eq!(all(), were, "{order:?}");
    }
    run("fn rm f");
    run(ends);
    assert!(!starts("ways").contains(&"00101168".to_string()));
    assert!(ways(&["export"]).contains("fn rm 0x00101168"));
    run(goes);
    run("fn create 0x101168");
    assert_eq!(all(), were);

    // What nothing leads to any more is no code either after a patch in it,
    // of NOPs or of bytes that are none, is gone.
    let code = || {
        let n = ways(&["java", "return p.getListing().getNumInstructions();"]);
        n + &ways(&["fn", "ls", "--fields", "address,size"])
    };
    run(ends);
    let cut = code();
    run(goes);
    for order in [
        &["patch nop 0x10117d", ends, "patch rm 0x10117d"][..],
        &["patch bytes 0x10119b 0606", ends, "patch rm 0x10119b"],
        // the call itself too, which ends the code once it is back
        &[
            "patch nop 0x10118f",
            "patch nop 0x101178",
            ends,
            "patch rm 0x101178",
            "patch rm 0x10118f",
        ],
    ] {
        for line in order {
            run(line);
        }
        assert_eq!(code(), cut, "{order:?}");
        run(goes);
        assert_eq!(all(), were, "{order:?}");
    }

    // The call that never returned, gone: `f` returns, and has the rest.
    run(ends);
    let short = all();
    assert_eq!(get("f")["noret"], true);
    let said = run("patch nop 0x101178");
    assert!(said.contains("f returns now"), "{said}");
    let f = get("f");
    assert!(
        f["noret"].is_null() && f["size"].as_u64() > Some(200),
        "{f}"
    );
    assert!(ways(&["dec", "f"]).contains("switch"));
    assert!(!ways(&["export"]).contains("0x00101168"), "nobody said so");
    let said = run("patch rm 0x101178");
    assert!(said.contains("f never returns now"), "{said}");
    assert_eq!(all(), short);
    run(goes);
    assert_eq!(all(), were);

    // One that goes round, and so never returns.
    let said = run("patch bytes note ebfe");
    assert!(said.contains("note, f never return now"), "{said}");
    assert_eq!(get("f")["size"], 21);
    let said = run("patch rm note");
    assert!(said.contains("note, f return now"), "{said}");
    assert_eq!(all(), were);

    // A jump out of the program is a call at the end, there again too.
    ways(&["patch", "asm", "0x10117d", "JMP 0x7f000000"]);
    let c = ways(&["dec", "f"]);
    assert!(
        c.contains("func_0x7f000000") && !c.contains("halt_baddata"),
        "{c}"
    );
    run(ends);
    assert!(!ways(&["dec", "f"]).contains("func_0x7f000000"));
    run(goes);
    assert_eq!(ways(&["dec", "f"]), c);
    run("patch rm 0x10117d");
    assert_eq!(all(), were);

    // Code in what was fill, before and after the jump there.
    let cave = "patch bytes 0x101061 b82a000000c3";
    for first in [true, false] {
        if first {
            run(cave);
        }
        ways(&["patch", "asm", "note", "JMP 0x101061"]);
        if !first {
            run(cave);
        }
        assert!(ways(&["dec", "note"]).contains("return 0x2a;"));
        assert_eq!(get("note")["size"], 11);
        run(if first {
            "patch rm note"
        } else {
            "patch rm 0x101061"
        });
        run(if first {
            "patch rm 0x101061"
        } else {
            "patch rm note"
        });
        assert_eq!(all(), were);
        assert_eq!(ways(&["patch", "ls"]), "");
    }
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

/// Thumb functions others end with a jump to, by the linker's veneers too,
/// and those that never come back (tests/fixtures/tails.cpp).
fn tails() {
    gd_ok(&["open", "tails.so"]);
    let get = |f: &str| json_obj("fn get", &on("tails", &["fn", "get", f]));
    let ends = get("0x20648");
    assert_eq!(ends["address"], "00020648", "two jump there: {ends}");
    assert_eq!(ends["size"], 20, "{ends}");
    let never = names("tails", &["fn", "ls", "-f", "noret AND NOT thunk"]);
    assert_eq!(never, ["loops", "gives_up"]);
    let r = rows(&on("tails", &["fn", "gaps", "-f", "NOT padding"]));
    assert!(r.is_empty(), "the constant after `gives_up`'s call: {r:?}");
    // By name or address, a library's calls of its own go through its PLT;
    // `twice`'s jump through a veneer too.
    let from = |target: &str| -> Vec<String> {
        let r = rows(&on("tails", &["xref", "to", target]));
        r.iter()
            .filter_map(|x| x["loc"].as_str()?.split_once('+'))
            .map(|(f, _)| f.to_string())
            .collect()
    };
    let shown = from("shown");
    for f in ["first", "second", "one_of", "twice"] {
        assert!(shown.contains(&f.to_string()), "{f}: {shown:?}");
    }
    assert_eq!(from(get("shown")["address"].as_str().unwrap()), shown);

    // Without symbols: the methods are in a vtable alone, by odd addresses.
    gd_ok(&["open", "tails.exe", "--name", "bare"]);
    let r = rows(&on("bare", &["class", "slots", "Shape"]));
    let methods: Vec<_> = r.iter().map(|x| x["value"].as_str().unwrap()).collect();
    assert_eq!(methods, ["0002031a", "00020328"]);
    let all = starts("bare");
    assert!(
        methods.iter().all(|a| all.contains(&a.to_string())),
        "{all:?}"
    );
    assert!(all.contains(&"00020260".to_string()), "`ends`: {all:?}");
}

/// The same on arm64 Windows, whose functions have parts elsewhere that they
/// go to by a register: code one lost and a patch led into another's, a
/// return behind what never does, and the register written over.
fn patched_parts() {
    let run = |line: &str| on("win_aarch64.dll", &line.split(' ').collect::<Vec<_>>());
    let all = || {
        ["0x1800011b0", "0x1800011d8", "0x180001250"]
            .map(|f| run(&format!("dis {f}")) + &run(&format!("xref from {f}")))
            .concat()
            + &run("fn ls --fields address,size,name,noret")
            + &run("export")
    };
    let were = all();
    for order in [
        [
            "fn noret 0x18000111c",
            "patch nop 0x180001284 -n 3",
            "fn noret 0x18000111c --off",
            "patch rm 0x180001284",
        ],
        [
            "patch nop 0x180001264",
            "fn noret 0x1800012b0",
            "fn noret 0x1800012b0 --off",
            "patch rm 0x180001264",
        ],
        [
            "fn noret 0x180001088",
            "patch bytes 0x1800011f8 7e8102d0",
            "fn noret 0x180001088 --off",
            "patch rm 0x1800011f8",
        ],
    ] {
        for line in order {
            run(line);
        }
        assert_eq!(all(), were, "{order:?}");
    }
    // A note tells of both in one function's code, and undo leaves nothing.
    for (at, both) in [("0x180001264", true), ("0x180001108", false)] {
        run(&format!("patch nop {at}"));
        for args in [&["0x1800012b0"][..], &["0x1800012b0", "--off"]] {
            let args = [&["-d", "win_aarch64.dll", "fn", "noret"], args].concat();
            let out = gd(&args);
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{err}");
            let note = "FUN_180001250 has a patch in the code this changes";
            assert_eq!(err.contains(note), both, "{at}: {err}");
        }
        run("undo -n 3");
        assert_eq!(all(), were, "{at}");
    }
}

/// The same on MIPS with patches in delay slots, one a branch, which none can
/// have there, and before a switch, where they are no instruction: what is
/// behind stays then, as nobody can say where that goes; and on RISC-V
/// (slots.c).
fn patched_slots() {
    gd_ok(&["open", "slots_mips.o"]);
    let count = "return p.getListing().getNumInstructions();";
    let run = |line: &str| on("slots_mips", &line.split(' ').collect::<Vec<_>>());
    let all = || {
        run("dis pick")
            + &run("dec pick")
            + &run("xref from pick")
            + &run("fn ls --fields address,size,name,noret")
            + &on("slots_mips", &["java", count])
            + &run("export")
    };
    let were = all();
    assert!(were.contains("case 5"), "{were}");
    for order in [
        &[
            "fn noret jump",
            "patch nop 0x100e4",
            "patch bytes 0x10100 6cbc3605",
            "fn noret jump --off",
            "patch rm 0x100e4",
            "patch rm 0x10100",
        ][..],
        &[
            "patch bytes 0x1012c 519a867f",
            "fn noret twice",
            "patch rm 0x1012c",
            "fn noret twice --off",
        ],
        &[
            "fn noret twice",
            "patch bytes 0x1012c 519a867f",
            "fn noret twice --off",
            "patch rm 0x1012c",
        ],
        // before that, the cases read again led to nothing: no jump there
        &[
            "fn noret jump",
            "patch bytes 0x100c8 3dbd5240",
            "fn noret jump --off",
            "patch rm 0x100c8",
        ],
    ] {
        for line in order {
            run(line);
        }
        assert_eq!(all(), were, "{order:?}");
    }
    run("fn noret jump");
    let cut = all();
    run("fn noret jump --off");
    run("patch bytes 0x100ac fd53d671");
    run("patch nop 0x10148");
    run("fn noret jump");
    let size = json_obj("fn get", &run("fn get pick"))["size"].clone();
    assert_eq!(size, 160, "but what is behind the call");
    run("patch rm 0x100ac");
    run("patch rm 0x10148");
    assert_eq!(all(), cut);
    run("fn noret jump --off");
    assert_eq!(all(), were);
    // its return written over, nobody can say that it has none
    run("patch bytes 0x1014c 3dbd5240");
    run("fn noret jump");
    assert!(json_obj("fn get", &run("fn get pick"))["noret"].is_null());
    run("patch rm 0x1014c");
    assert_eq!(all(), cut);
    run("fn noret jump --off");
    assert_eq!(all(), were);

    // RISC-V, whose calls are by a register: one that is back ends its
    // function, and before one at a function's end nothing refers to more.
    gd_ok(&["open", "slots_riscv64.o"]);
    let run = |line: &str| on("slots_riscv64", &line.split(' ').collect::<Vec<_>>());
    let all = || {
        run("dis twice")
            + &run("xref from twice")
            + &run("xref from tail")
            + &run("fn ls --fields address,size,name,noret")
            + &on("slots_riscv64", &["java", count])
    };
    let were = all();
    run("patch bytes 0x10004c f5a17561");
    run("patch rm 0x10004c");
    assert_eq!(all(), were);
    run("fn noret stop");
    let cut = all();
    assert!(cut.lines().count() < were.lines().count(), "{cut}");
    run("fn noret stop --off");
    run("patch bytes 0x100022 24dffbe8");
    run("fn noret stop");
    run("patch rm 0x100022");
    assert_eq!(all(), cut);
    run("fn noret stop --off");
    assert_eq!(all(), were);
}

/// MIPS: the first page of a library is where its GOT says, and a call has
/// a slot after it.
fn tails_mips() {
    let d = json_obj("open", &gd_ok(&["open", "tails_mips.so"]));
    assert_eq!(d["relocations_applied"], 1, "{d}");
    let c = on("tails_mips", &["dec", "twice"]);
    assert!(c.contains("shown(\"twice\","), "{c}");
    let never = names("tails_mips", &["fn", "ls", "-f", "noret"]);
    assert_eq!(never, ["loops", "gives_up"]);

    // A call goes where t9 says: without the load, back to `start` itself.
    let all = || {
        let c = on("tails_mips", &["dec", "start"]);
        let code = on("tails_mips", &["dis", "start"]);
        c + &code + &on("tails_mips", &["fn", "ls", "--fields", "name,size,noret"])
    };
    let were = all();
    on("tails_mips", &["fn", "noret", "twice"]);
    on("tails_mips", &["patch", "nop", "0x20964"]);
    on("tails_mips", &["fn", "noret", "twice", "--off"]);
    assert_ne!(all(), were);
    on("tails_mips", &["patch", "rm", "0x20964"]);
    assert_eq!(all(), were);

    // Behind the slot of a call that ends the code nothing leads to a patch.
    let count = "return p.getListing().getNumInstructions();";
    let code = || on("tails_mips", &["java", count]);
    on("tails_mips", &["fn", "noret", "twice"]);
    let cut = code();
    on("tails_mips", &["fn", "noret", "twice", "--off"]);
    on("tails_mips", &["patch", "nop", "0x20978"]);
    on("tails_mips", &["fn", "noret", "twice"]);
    on("tails_mips", &["patch", "rm", "0x20978"]);
    assert_eq!(code(), cut);
    on("tails_mips", &["fn", "noret", "twice", "--off"]);
    assert_eq!(all(), were);
}

/// 64-bit PowerPC: a function with two entries is one, r2 is what its code
/// makes of it, also after a call by a linker's stub, and those are thunks.
fn tails_ppc64() {
    gd_ok(&["open", "tails_ppc64.so"]);
    let all = names("tails_ppc64", &["fn", "ls"]);
    assert!(!all.iter().any(|n| n.starts_with('.')), "halves: {all:?}");
    let c = on("tails_ppc64", &["dec", "first", "twice"]);
    assert!(c.contains("shown(\"twice\","), "a string by r2: {c}");
    assert!(
        c.contains("shown(\"first\"") && !c.contains("__elfv2"),
        "{c}"
    );
    // `ends`, by a jump to its second entry: a call.
    let to = gd_ok(&["-d", "tails_ppc64", "cg", "callees", "second"]);
    assert_eq!(rows(&to).len(), 2, "{to}");
    let from = on("tails_ppc64", &["xref", "to", "shown", "-o", "json"]);
    for by in ["first+", "second+", "one_of+"] {
        assert!(from.contains(by), "calls through a stub: {from}");
    }
    // Code nothing refers to, after zeros and a trap: instructions are at
    // multiples of 4.
    let words = [
        0,
        0x7fe00008,
        0x5464_2834,
        0x7c63_2050,
        0x3863_0077,
        0x4e80_0020u32,
    ];
    let image: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    std::fs::write(ws().join("ppc.bin"), image).unwrap();
    let lang = ["--language", "PowerPC:LE:64:A2ALT", "--base", "0x10000"];
    gd_ok(&[&["open", "ppc.bin"][..], &lang].concat());
    let r = first_row(&on("ppc", &["fn", "gaps"]));
    assert_eq!(
        (hex(r["address"].as_str().unwrap()), &r["insns"]),
        (0x10008, &4.into()),
        "{r}"
    );
    // One that was removed stays so, though the global entry is made first.
    on("tails_ppc64", &["fn", "rm", "one_of"]);
    let left = starts("tails_ppc64");
    gd_ok(&["open", "tails_ppc64", "--analyze"]);
    assert_eq!(starts("tails_ppc64"), left);
    let work = on("tails_ppc64", &["export"]);
    assert!(work.contains("\nfn rm "), "{work}");
}

/// A raw image's registers and RAM, which the file has nothing of: each
/// access to a register is there, in the C's order.
fn registers() {
    let lang = ["--language", "ARM:LE:32:Cortex", "--base", "0x8000000"];
    let o = gd(&[&["open", "registers.bin", "--name", "mcu"][..], &lang].concat());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("\"registers\":6"),
        "{out}"
    );
    // main ends with a jump to `ack`, back over what it calls
    let fns = rows(&on("mcu", &["fn", "ls"]));
    assert!(fns.iter().any(|f| f["address"] == "08000078"), "{fns:?}");
    let c = on("mcu", &["dec", "0x8000050"]);
    let at = |s: &str| c.find(s).unwrap_or_else(|| panic!("no {s} in {c}"));
    assert!(at("= 0x45670123") < at("= 0xcdef89ab"), "both keys: {c}");
    assert!(at("DAT_40022010 = 1") < at("DAT_40022010 = 0"), "{c}");

    let accesses = |f: &str| -> Vec<String> {
        let row = |r: &Json| {
            let of = |k: &str| r[k].as_str().unwrap_or("").to_string();
            format!(
                "{} {} {} {}",
                of("kind"),
                r["size"],
                of("expr"),
                of("value")
            )
        };
        let all = rows(&on("mcu", &["fn", "mem", f]));
        all.iter().map(|r| row(r).trim_end().to_string()).collect()
    };
    assert_eq!(
        accesses("0x8000050"),
        [
            "store 4 DAT_40022004 0x45670123",
            "store 4 DAT_40022004 0xcdef89ab",
            "store 4 DAT_40022010 1",
            "store 4 DAT_40022010 0",
        ],
        "unlock"
    );
    assert_eq!(
        accesses("0x8000078"),
        [
            "load 4 DAT_40013808",
            "load 4 DAT_40013800",
            "load 4 DAT_40013800"
        ],
        "ack: one read for its effect, and two of one register"
    );
    let all = accesses("0x80000ac");
    let sent = |s: &&String| s.starts_with("store 1 DAT_4001380c");
    assert_eq!(all.iter().filter(sent).count(), 5, "fifo: {all:?}");
    // Ghidra has no reference to the first: `movw r1; movt r1; str [r1,#4]`
    let ram = ["store 4 DAT_20000004 param_1", "store 1 DAT_20000012 5"];
    assert_eq!(accesses("0x80000cc"), ram, "ram");
    assert!(on("mcu", &["xref", "to", "0x20000004"]).contains("write"));
    let r = rows(&on("mcu", &["xref", "to", "0x40023808"]));
    let writes = r.iter().filter(|r| r["kind"] == "write").count();
    assert_eq!(writes, 2, "setup: {r:?}");

    let map = rows(&on("mcu", &["mem", "map"]));
    let of = |a: &str| map.iter().find(|r| r["start"] == a).unwrap();
    assert_eq!(of("40022000")["volatile"], true, "{map:?}");
    assert!(of("20000000")["volatile"].is_null(), "RAM: {map:?}");
}

/// Registers behind the RAM gd gave a raw image, but far from the program:
/// every write to them stays.
fn registers_behind_ram() {
    let code: [u32; 7] = [
        0xd2a0_21e8, // mov x8, #0x10f0000
        0xb900_0100, // str w0, [x8]
        0xd2a0_3009, // mov x9, #0x1800000
        0x5280_002a, // mov w10, #1
        0xb900_012a, // str w10, [x9]
        0xb900_013f, // str wzr, [x9]
        0xd65f_03c0, // ret
    ];
    let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    std::fs::write(ws().join("behind_ram.bin"), bytes).unwrap();
    let raw = ["--language", "AARCH64:LE:64:v8A", "--base", "0x100000"];
    let name = ["open", "behind_ram.bin", "--name", "far"];
    gd_ok(&[&name[..], &raw].concat());
    on("far", &["fn", "create", "0x100000"]);
    gd_ok(&["open", "far", "--analyze"]);
    let map = rows(&on("far", &["mem", "map"]));
    let of = |a: &str| map.iter().find(|r| r["start"] == a);
    assert!(
        of("010f0000").is_some_and(|r| r["volatile"].is_null())
            && of("01800000").is_some_and(|r| r["volatile"] == true),
        "{map:?}"
    );
    let c = on("far", &["dec", "0x100000"]);
    assert_eq!(c.matches("DAT_01800000 = ").count(), 2, "{c}");
}

/// Relocations Ghidra's loader writes wrongly: a store's on RISC-V, those of
/// the TOC on 64-bit little-endian PowerPC.
fn miswritten() {
    gd_ok(&["open", "undefined_riscv64.o", "--name", "stores"]);
    let all = rows(&on("stores", &["fn", "mem", "mark"]));
    assert_eq!(all[1]["expr"], "beside", "{all:?}");
    gd_ok(&["open", "undefined_powerpc64le.o", "--name", "toc"]);
    let c = on("toc", &["dec", "near"]);
    assert!(!c.contains("bad instruction") && c.contains("last"), "{c}");
}

/// Functions of an object file that end in a call that never comes back. On
/// RISC-V only the unwind tables say so of another file's `stop`, whose
/// relocations Ghidra writes as 0; x86's padding is no code of `quits`.
fn fatal() {
    for (file, refuse, quits) in [("fatal_riscv64", 22, 16), ("fatal_x86_64", 13, 9)] {
        gd_ok(&["open", &format!("{file}.o")]);
        let get = |f: &str| json_obj("fn get", &on(file, &["fn", "get", f]));
        assert_eq!(get("stop")["noret"], true, "{file}: {}", get("stop"));
        for (f, size) in [("refuse", refuse), ("quits", quits)] {
            let d = get(f);
            assert!(d["size"] == size && d["noret"] == true, "{file}: {d}");
        }
        assert!(get("report")["noret"].is_null(), "{file}: it may return");
        // `lui a0`, the high half of `noted`, isn't the image's first function
        let r = rows(&on(file, &["xref", "to", "first"]));
        assert!(r.is_empty(), "{file}: {r:?}");
    }
}

/// Linux's tables: a function goes on after a warning's trap, not after
/// `BUG()`'s, and to where a static key or a fault leads; the C has the
/// first, with what the registers held, and says that it lacks the others.
/// The symbols say how far each function goes, `warned.cold` with it.
fn linux() {
    let names = [
        "bug", "keyed", "only", "reads", "start", "unkeyed", "warned",
    ];
    // a warning with a message, which is a call on x86
    let calls = ["__SCT__WARN_trap", "__WARN_trap", "counted", "spoken"];
    for file in ["kernel_x86_64", "kernel_terse", "kernel_aarch64"] {
        let d = json_obj("open", &gd_ok(&["open", &format!("{file}.o")]));
        let mut names = names.to_vec();
        if file != "kernel_aarch64" {
            names.extend(calls);
            names.sort();
            let c = on(file, &["dec", "spoken"]);
            assert!(c.contains("* 7") && c.contains("+ 0xd"), "{file}: {c}");
            // its message says what it takes: `%ld`, `%-8s`, `%%`, `%#lx`, `%d`
            let c = on(file, &["dec", "counted"]);
            assert!(c.contains(",param_2,param_3,param_4,0x4d);"), "{file}: {c}");
            let d = json_obj("fn get", &on(file, &["fn", "get", "__WARN_trap"]));
            assert!(d["noret"].is_null() && d["size"] == 6, "{file}: {d}");
        }
        let flows = if file == "kernel_aarch64" { 6 } else { 7 };
        assert_eq!(d["linux_flows"], flows, "{file}: {d}");
        let all = rows(&on(file, &["fn", "ls"]));
        let mut have: Vec<_> = all.iter().map(|f| f["name"].as_str().unwrap()).collect();
        have.sort();
        assert_eq!(have, names, "{file}");
        let gaps = rows(&on(file, &["fn", "gaps"]));
        assert!(gaps.is_empty(), "{file}: {gaps:?}");
        for (to, from) in [
            ("after", &["warned"][..]),
            ("told", &["warned"]),
            ("slow", &["keyed", "unkeyed"]),
            ("fast", &["bug", "keyed", "unkeyed"]),
            ("failed", &["reads"]),
        ] {
            let mut by: Vec<_> = rows(&on(file, &["xref", "to", to]))
                .iter()
                .map(|r| {
                    let of = r["function"].as_str().or(r["loc"].as_str()).unwrap();
                    of.split('+').next().unwrap().to_string()
                })
                .collect();
            by.sort();
            by.dedup();
            assert_eq!(by, from, "{file}: {to}");
        }
        let c = on(file, &["dec", "warned"]);
        assert!(
            c.contains("told(\"kernel.c\")") && c.contains("after(param_1,param_2)"),
            "{file}: {c}"
        );
        assert!(!c.contains("(*") && !c.contains("extraout"), "{file}: {c}");
        assert!(on(file, &["dec", "bug"]).contains("Does not return"));
        // -5, in a register whose type nothing says
        let c = on(file, &["dec", "only"]);
        assert!(c.contains("return 0xfffffffb;"), "{file}: {c}");
        // the source's name, line and condition, which is nobody's note
        let (place, more, known, noted) = match file {
            "kernel_x86_64" => (" kernel.c:77", ": p->a > p->b", "kernel.c:77", 6),
            "kernel_terse" => ("", ": p->a > p->b", "p->a", 5),
            _ => (" kernel.c:77", "", "kernel.c:77", 4),
        };
        for (f, says) in [("warned", "WARN"), ("bug", "BUG")] {
            let says = format!("{says}{place}{more}");
            let code = rows(&on(file, &["dis", f, "-o", "jsonl"]));
            assert!(
                code.iter().any(|i| i["comment"] == says.as_str()),
                "{f}: {code:?}"
            );
        }
        let notes = |all: &[&str]| rows(&on(file, &[&["cmt", "ls", known], all].concat()));
        assert_eq!(
            (notes(&[]).len(), notes(&["--all"]).len()),
            (0, noted),
            "{file}"
        );
        // one that only looks like it is somebody's, and one at a trap stays
        let code = rows(&on(file, &["dis", "warned", "-o", "jsonl"]));
        let trap = code.iter().find(|i| i.get("comment").is_some()).unwrap();
        on(
            file,
            &["cmt", "set", "keyed", &format!("BUG {known}: mine")],
        );
        let at = trap["address"].as_str().unwrap();
        on(file, &["cmt", "set", at, &format!("like {known}")]);
        gd_ok(&["open", file, "--analyze"]);
        let mut mine: Vec<_> = notes(&[]).iter().map(|c| c["text"].to_string()).collect();
        mine.sort();
        assert_eq!(
            mine,
            [
                format!("\"BUG {known}: mine\""),
                format!("\"like {known}\"")
            ],
            "{file}"
        );
        for (f, lost) in [("keyed", "slow"), ("unkeyed", "slow"), ("reads", "failed")] {
            let o = gd(&["-d", file, "dec", f]);
            let note = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(
                note.contains(&format!("the C of {f} lacks")) && note.contains(lost),
                "{file}: {note}"
            );
        }
    }
}

/// A linked kernel whose returns are jumps to `__x86_return_thunk`: one that
/// is only that is no thunk, whose call would be a return as well. The thunks
/// go by the names Ghidra knows, not by those the symbols have first.
fn linked() {
    // Ghidra's analyzer goes by the first program's call fixups in all that
    // follow, which lack those a kernel gets.
    gd_ok(&["open", "kernel_terse.o", "--fresh"]);
    gd_ok(&["open", "kernel_linked"]);
    let all = rows(&on("kernel_linked", &["fn", "ls"]));
    assert_eq!(all.len(), 28, "{all:?}");
    let gaps = rows(&on("kernel_linked", &["fn", "gaps"]));
    assert!(gaps.is_empty(), "{gaps:?}");
    let c = on("kernel_linked", &["dec", "idle", "nothing", "only"]);
    for has in ["nothing();", "fast(param_1)", "+ 0xe", "return 0xfffffffb;"] {
        assert!(c.contains(has), "{has}: {c}");
    }
    let c = on("kernel_linked", &["dec", "warned", "calls"]);
    for has in ["after(param_1,param_2)", "(*param_1)(param_2)", "+ 0xf"] {
        assert!(c.contains(has), "{has}: {c}");
    }
    // through rsi, which Ghidra has no call fixup for: a call, and a jump
    let c = on("kernel_linked", &["dec", "asks", "hands"]);
    for has in ["(*param_2)(", "+ 0x11", "(*param_2)(param_1 ^ 0x12)"] {
        assert!(c.contains(has), "{has}: {c}");
    }
    let c = on("kernel_linked", &["dec", "many"]);
    assert!(
        c.contains("param_7 * 0x13") && c.contains("- param_8"),
        "{c}"
    );
}

/// Of a processor's variants Ghidra's loader takes any: the ordinary one is
/// meant, unless the file says another. A PowerPC program taken for an
/// e500's has no floating point in its C.
fn variants() {
    for (file, language) in [
        ("powerpc", "PowerPC:BE:32:default"),
        ("e500", "PowerPC:BE:32:e500"),
        ("m68k", "68000:BE:32:default"),
        ("coldfire", "68000:BE:32:Coldfire"),
        ("riscv32", "RISCV:LE:32:default"),
        ("andes", "RISCV:LE:32:AndeStar_v5"),
    ] {
        let d = json_obj("open", &gd_ok(&["open", &format!("plain_{file}.o")]));
        assert_eq!(d["language"], language, "{file}: {d}");
    }
    let c = on("plain_powerpc", &["dec", "scale"]);
    assert!(c.contains("return param_1 * param_2 + param_1;"), "{c}");
}

/// Variables of another file, of which an object file has only the name: one
/// it goes far into isn't what comes after it in the loader's list.
fn undefined() {
    let functions = ["family", "mark", "ends", "near"];
    for file in [
        "undefined_x86_64.o",
        "undefined_i386.o",
        "undefined_aarch64.o",
        "undefined_armv7.o",
        "undefined_thumbv7m.o",
        "undefined_riscv32.o",
        "undefined_riscv64.o",
        "undefined_powerpc64le.o",
        "undefined_mips.o",
        "undefined_win64.obj",
        "undefined_win32.obj",
    ] {
        let name = file.split('.').next().unwrap();
        gd_ok(&["open", file, "--name", name]);
        let all = rows(&on(name, &[&["fn", "mem"][..], &functions].concat()));
        let mut places: Vec<_> = all
            .iter()
            .map(|r| r["expr"].as_str().unwrap().trim_start_matches('_'))
            .collect();
        places.sort();
        assert_eq!(
            places,
            [
                "beside",
                "boot_cpu+0x28",
                "boot_cpu+0xfc",
                "last",
                "table+0x4",
                "table+0xfc-$k*4",
            ],
            "{file}"
        );
    }
    let c = on("undefined_x86_64", &["dec", "mark"]);
    assert!(
        c.contains("beside = 1;") && c.contains("boot_cpu._252_4_ = "),
        "{c}"
    );
    // The program has the file's bytes, and its hash.
    let file = std::fs::read(fixtures().join("undefined_x86_64.o")).unwrap();
    let sum = gd::bridge::hex_of(<sha2::Sha256 as sha2::Digest>::digest(&file));
    let info = json_obj("info", &on("undefined_x86_64", &["info"]));
    assert_eq!(info["sha256"], sum);
    let table = ["mem", "read", ".symtab::00000000", "0x120"];
    let bytes = |more: &[&str]| on("undefined_x86_64", &[&table, more].concat());
    assert_eq!(bytes(&[]), bytes(&["--file-bytes"]));
    let symbol = bytes(&[]);
    assert!(!symbol.is_empty(), "{symbol}");
}

/// The room Linux leaves before a function has a symbol, but is none.
fn prefixed() {
    let d = json_obj("open", &gd_ok(&["open", "prefixed.o"]));
    assert_eq!(d["relocations_applied"], 2, "{d}");
    // `.quad another_key + 2 - .`: Ghidra knows no such difference.
    let table = on("prefixed", &["mem", "map"]);
    let table = rows(&table)
        .into_iter()
        .find(|b| b["name"] == "__jump_table");
    let at = hex(table.unwrap()["start"].as_str().unwrap());
    for (word, name, more) in [(8, "another_key", 2), (16, "own_key", 1)] {
        let from = format!("{:#x}", at + word);
        let read = rows(&on("prefixed", &["mem", "read", &from, "--as", "i64"]));
        let by = read[0]["value"].as_i64().unwrap();
        let of = rows(&on("prefixed", &["sym", "ls", name]));
        let key = hex(of[0]["address"].as_str().unwrap());
        assert_eq!((at + word).wrapping_add_signed(by), key + more, "{name}");
    }
    let all = rows(&on("prefixed", &["fn", "ls"]));
    let mut names: Vec<_> = all.iter().map(|f| f["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "__pfx_alone",
            "after",
            "checked",
            "ends",
            "helper",
            "hidden",
            "later",
            "work"
        ]
    );
    // One returns from inside an instruction, so what follows its call runs.
    let never: Vec<_> = all.iter().filter(|f| f["noret"] == true).collect();
    assert!(never.iter().all(|f| f["name"] != "hidden"), "{never:?}");
    let c = on("prefixed", &["dec", "after"]);
    assert!(c.contains("+ 5"), "{c}");
    let label = rows(&on("prefixed", &["sym", "ls", "__pfx_work"]));
    assert_eq!(label[0]["kind"], "label", "{label:?}");
    let hits = rows(&on("prefixed", &["find", "c", "helper("]));
    assert!(
        hits.iter()
            .all(|h| !h["function"].as_str().unwrap().starts_with("__")),
        "{hits:?}"
    );
}

/// The types and prototypes in a kernel's, a module's and an eBPF program's
/// BTF, from the first import on and without anything set by hand.
fn btf() {
    // A module's go on from its kernel's, and say nothing without them.
    let o = gd(&["open", "btf_module.o"]);
    let note = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        o.status.success() && note.contains("--btf VMLINUX"),
        "{note}"
    );
    assert!(on("btf_module", &["dec", "card_depth"]).contains("param_1 +"));
    let (code, err) = gd_err(&["open", "btf_module.o", "--btf", "btf_kernel.btf"]);
    assert!(code == Some(2) && err.contains("imported already"), "{err}");
    // Of another kernel, or no kernel at all: as it was.
    for (kernel, why) in [
        ("btf_bpf.o", "not a module of the kernel"),
        ("btf_module.o", "a module's BTF, not a kernel's"),
        ("hello", "has no BTF"),
    ] {
        let (code, err) = gd_err(&["open", "btf_module.o", "--fresh", "--btf", kernel]);
        assert!(code == Some(2) && err.contains(why), "{kernel}: {err}");
    }
    let fresh = ["open", "btf_module.o", "--fresh"];
    let d = json_obj(
        "open",
        &gd_ok(&[&fresh[..], &["--btf", "btf_kernel.btf"]].concat()),
    );
    // Those of its four functions in C, and of what they call but `unknown`,
    // which no kernel has, and `device_copy`.
    assert_eq!(d["btf_prototypes"], 7, "{d}");
    let c = on("btf_module", &["dec", "card_start"]);
    for has in [
        "int card_start(own *o,u32 flags)",
        "->mode == 3",
        "\"%s: %d users\"",
        "->users).counter",
        "->ops->start)(",
        "o->count",
    ] {
        assert!(c.contains(has), "{has}: {c}");
    }
    assert!(!c.contains("Unknown calling convention"), "{c}");
    let c = on("btf_module", &["dec", "card_depth"]);
    assert!(
        c.contains("o->dev->queue->owner->queue->depth") && c.contains(".columns"),
        "{c}"
    );
    // BTF has what is in assembly take nothing: the calls and the code say
    // what it takes, and that others do take nothing.
    let c = on("btf_module", &["dec", "card_save", "card_raw"]);
    for has in [
        "= device_copy(q->marks,o->dev->name,8);",
        "device_sync();",
        "card_raw(long param_1,undefined8 param_2)",
    ] {
        assert!(c.contains(has), "{has}: {c}");
    }
    let of = on("btf_module", &["fn", "get", "device_sync"]);
    assert!(of.contains("void device_sync(void)"), "{of}");
    // What is around a member isn't the next element's.
    let o = gd(&["-d", "btf_module", "xref", "to", "list.next"]);
    let note = String::from_utf8_lossy(&o.stderr).into_owned();
    let uses = rows(&String::from_utf8_lossy(&o.stdout));
    let elements: Vec<_> = uses.iter().map(|r| r.get("element").cloned()).collect();
    assert!(
        note.contains("1 of these is not at the pointer") && note.contains("container_of"),
        "{note}"
    );
    assert!(
        elements.contains(&None) && elements.contains(&Some(json!(1))),
        "{uses:?}"
    );
    let own = rows(&on(
        "btf_module",
        &["fn", "mem", "card_job", "-f", "NOT element"],
    ));
    assert!(own.len() == 1 && own[0]["field"] == "list.next", "{own:?}");
    let shape = |db: &str, ty: &str| on(db, &["type", "get", ty, "-o", "compact"]);
    // No prototype leads to it.
    let job = shape("btf_module", "job");
    assert!(job.contains("list link; // 0x8"), "{job}");
    let device = shape("btf_module", "device");
    for has in [
        "operations *ops; // 0x0",
        "u32:5 mode; // 0x14",
        "u32:12 errors; // 0x14",
        "atomic_t users; // 0x18",
        "list list; // 0x28",
        "char name[8]; // 0x38",
        "u32 extra[0]; // 0x40",
        "}; // size 0x40",
    ] {
        assert!(device.contains(has), "{has}: {device}");
    }
    let log = on("btf_module", &["fn", "get", "device_print"]);
    assert!(log.contains("char * text, ...)"), "{log}");
    // An empty structure takes no room, a negative value is one.
    let queue = shape("btf_module", "queue");
    assert!(queue.contains("u32 depth; // 0x0"), "{queue}");
    let state = shape("btf_module", "state");
    assert!(state.contains("BROKEN = -0x1"), "{state}");
    // Nobody set them, and the next import has them from the same kernel.
    let mine = on("btf_module", &["export"]);
    assert!(mine.lines().all(|l| l.starts_with('#')), "{mine}");
    let d = json_obj("open", &gd_ok(&fresh));
    assert_eq!(d["btf_prototypes"], 7, "{d}");
    // That kernel may be another by then, or gone: said, and no error.
    let kernel = ws().join("btf_kernel.btf");
    let bytes = std::fs::read(&kernel).unwrap();
    std::fs::copy(ws().join("btf_bpf.o"), &kernel).unwrap();
    for why in ["not a module of the kernel", "isn't there"] {
        let o = gd(&fresh);
        let note = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success() && note.contains(why), "{why}: {note}");
        let _ = std::fs::remove_file(&kernel);
    }
    std::fs::write(&kernel, bytes).unwrap();
    let d = json_obj("open", &gd_ok(&fresh));
    assert_eq!(d["btf_prototypes"], 7, "back again: {d}");

    // One built outside the kernel's tree has what its kernel's types are
    // called and how large they are: alone, and with a kernel that has them,
    // or others.
    let with = |file: &str, kernel: &str| {
        let o = gd(&["open", file, "--fresh", "--btf", kernel]);
        let note = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{file} {kernel}: {note}");
        let d = json_obj("open", &String::from_utf8_lossy(&o.stdout));
        (d["btf_prototypes"].clone(), note)
    };
    let o = gd(&["open", "btf_outside.o"]);
    let note = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        o.status.success() && note.contains("--btf VMLINUX"),
        "{note}"
    );
    assert!(on("btf_outside", &["dec", "card_depth"]).contains("int card_depth(own *o)"));
    let (n, note) = with("btf_outside.o", "btf_bpf.o");
    assert!(
        n == 4 && note.contains("of the kernel's types btf_outside was built with are not in"),
        "{n} {note}"
    );
    for kernel in ["btf_kernel.btf", "btf_vmlinux.o"] {
        let (n, note) = with("btf_outside.o", kernel);
        assert!(n == 7 && !note.contains("types"), "{kernel}: {n} {note}");
        assert_eq!(shape("btf_outside", "device"), device, "{kernel}");
        let c = on("btf_outside", &["dec", "card_depth"]);
        assert!(c.contains("o->dev->queue->owner->queue->depth"), "{c}");
    }
    // One without any says its release: the kernel's prototypes, for that.
    let (n, note) = with("btf_plain.o", "btf_vmlinux.o");
    assert!(n == 3 && !note.contains("release"), "{n} {note}");
    assert!(on("btf_plain", &["dec", "card_start"]).contains("dev->mode == 3"));
    let (n, note) = with("btf_plain.o", "btf_kernel.btf");
    assert!(
        n == 3 && note.contains("doesn't say its release") && note.contains("7.3.10-fixture"),
        "{n} {note}"
    );
    let mut other = std::fs::read(ws().join("btf_vmlinux.o")).unwrap();
    let at = find(&other, b"7.3.10-fixture");
    other[at + 2] = b'4';
    std::fs::write(ws().join("btf_other.o"), other).unwrap();
    let (code, err) = gd_err(&["open", "btf_plain.o", "--fresh", "--btf", "btf_other.o"]);
    assert!(
        code == Some(2) && err.contains("is of Linux 7.3.10-fixture") && err.contains("7.4.10"),
        "{err}"
    );
    // Its own part of the kernel's broken: opened without the types, and said.
    let mut broken = std::fs::read(ws().join("btf_outside.o")).unwrap();
    let magic = [0x9f, 0xeb, 1, 0];
    let parts: Vec<_> = (0..broken.len())
        .filter(|&i| broken[i..].starts_with(&magic))
        .collect();
    assert_eq!(parts.len(), 2, ".BTF and .BTF.base");
    // its third type, `struct list`: a pointer to a type it doesn't have
    let list = parts[1] + 64 + 4;
    broken[list..list + 8].copy_from_slice(&[0, 0, 0, 2, 0xff, 0xff, 0xff, 0x7f]);
    std::fs::write(ws().join("base.o"), broken).unwrap();
    let o = gd(&["open", "base.o"]);
    let note = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        o.status.success() && note.contains("its .BTF.base is broken: no types are from it"),
        "{note}"
    );
    // No compiler makes these; the program opens without them.
    for (file, card, why) in [
        ("loop.o", [0, 2 << 24, 2, 0, 0, 0], "types in themselves"),
        ("inside.o", [3, 4 << 24 | 1, 8, 1, 2, 0], "within it"),
    ] {
        std::fs::write(ws().join(file), hostile(card)).unwrap();
        let o = gd(&["open", file]);
        let note = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(
            o.status.success() && note.contains(why) && note.contains("no types are from it"),
            "{file}: {note}"
        );
    }

    // Modules come compressed.
    std::fs::write(ws().join("packed.ko.zst"), b"\x28\xb5\x2f\xfd\x04\x00\x01").unwrap();
    let (code, err) = gd_err(&["open", "packed.ko.zst"]);
    assert!(
        code == Some(2) && err.contains("compressed (zstd)") && err.contains("zstd -d"),
        "{err}"
    );

    // Whole by itself: a kernel's, here with the first bit the highest, and
    // an eBPF program's.
    let d = json_obj("open", &gd_ok(&["open", "btf_big.o"]));
    assert_eq!(d["btf_prototypes"], 6, "{d}");
    let c = on("btf_big", &["dec", "device_wait"]);
    assert!(c.contains("dev->mode * ms + dev->queue->depth"), "{c}");
    // 32-bit x86's passes three in registers.
    gd_ok(&["open", "btf_i386.o"]);
    let c = on("btf_i386", &["dec", "device_wait"]);
    assert!(c.contains("dev->mode * ms + dev->queue->depth"), "{c}");
    gd_ok(&["open", "btf_bpf.o"]);
    let c = on("btf_bpf", &["dec", "account", "filter"]);
    // `measure` is the kernel's, and the lookup one of its helpers, which
    // are called by number.
    for has in [
        "s->packets = s->packets + 1",
        "s = bpf_map_lookup_elem(counts,&",
        "measure(s,0x5dc)",
    ] {
        assert!(c.contains(has), "{has}: {c}");
    }
    let of = on("btf_bpf", &["fn", "get", "measure"]);
    assert!(of.contains("int measure(stats * "), "{of}");
    let all = rows(&on("btf_bpf", &["fn", "ls"]));
    let info = json_obj("info", &on("btf_bpf", &["info"]));
    assert!(all.len() == 2 && info["functions"] == 2, "{all:?} {info}");
    let (code, err) = gd_err(&["-d", "btf_bpf", "dec", "bpf_map_lookup_elem"]);
    assert!(
        code == Some(1) && err.contains("a helper of the kernel's"),
        "{err}"
    );
    let d = json_obj(
        "open",
        &gd_ok(&["open", "btf_bpf.o", "--name", "plain", "--no-recover"]),
    );
    assert!(d.get("btf_types").is_none(), "{d}");
    // Nothing for --btf to complete.
    let (code, err) = gd_err(&["open", "hello", "--btf", "btf_kernel.btf"]);
    assert!(code == Some(2) && err.contains("hello has no BTF"), "{err}");
}

fn find(all: &[u8], what: &[u8]) -> usize {
    all.windows(what.len()).position(|w| w == what).unwrap()
}

/// btf_vmlinux.o with other BTF: `int device_wait(2 d)`, where the type 2 is
/// a pointer or a structure with one member, by its six words.
fn hostile(two: [u32; 6]) -> Vec<u8> {
    let names = b"\0d\0card\0device_wait\0";
    let two = if two[1] == 2 << 24 {
        &two[..3]
    } else {
        &two[..]
    };
    #[rustfmt::skip]
    let types = [
        &[0, 1 << 24, 4, 32 | 1 << 24][..], // 1: int
        two,
        &[0, 13 << 24 | 1, 1, 1, 2], // 3: int (2 d)
        &[8, 12 << 24, 3],
    ]
    .concat();
    let size = 4 * types.len() as u32;
    let head = [0x1_eb9f, 24, 0, size, size, names.len() as u32];
    let mut all = std::fs::read(ws().join("btf_vmlinux.o")).unwrap();
    let mut at = find(&all, b"\x9f\xeb\x01\x00");
    for word in head.iter().chain(&types) {
        all[at..at + 4].copy_from_slice(&word.to_le_bytes());
        at += 4;
    }
    all[at..at + names.len()].copy_from_slice(names);
    all
}

/// A Cortex-M image: its vectors say where its code starts.
fn vectors() {
    let mut image = vec![0u8; 0x40];
    let mut word = |i: usize, v: u32| image[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    word(0, 0x2000_5000); // the stack's top
    word(1, 0x0800_0041); // reset
    for i in [2, 3, 15] {
        word(i, 0x0800_0049);
    }
    #[rustfmt::skip]
    image.extend_from_slice(&[
        // 0x40: push {r7,lr}; bl 0x50; pop {r7,pc}
        0x80, 0xb5, 0x00, 0xf0, 0x05, 0xf8, 0x80, 0xbd,
        // 0x48: b .; nop
        0xfe, 0xe7, 0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf,
        // 0x50: adds r0,#1; bx lr. 0x54, which nothing calls: adds r0,#2;
        // bx lr
        0x01, 0x30, 0x70, 0x47, 0x02, 0x30, 0x70, 0x47,
    ]);
    std::fs::write(ws().join("cortex.bin"), &image).unwrap();
    let open = |name: &str, lang: &str| {
        let args = ["open", "cortex.bin", "--name", name, "--language", lang];
        let o = gd(&[&args[..], &["--base", "0x8000000"]].concat());
        assert!(o.status.success(), "{o:?}");
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    open("m4", "ARM:LE:32:Cortex");
    assert_eq!(
        starts("m4"),
        ["08000040", "08000048", "08000050", "08000054"],
        "the last by where it is"
    );
    let r = rows(&on("m4", &["mem", "read", "0x8000004", "--as", "ptr"]));
    assert_eq!(r[0]["target"], "FUN_08000040", "a Thumb pointer: {r:?}");
    let r = rows(&on("m4", &["fn", "gaps", "-f", "NOT padding"]));
    assert!(r.is_empty(), "{r:?}");

    // Another ARM's image has no such table. The low bit of an address says
    // Thumb there, as in a pointer.
    open("arm7", "ARM:LE:32:v7");
    assert_eq!(starts("arm7"), starts("m4"));
    on("arm7", &["fn", "rm", "0x8000054"]);
    on("arm7", &["fn", "create", "0x8000055"]);
    let f = json_obj("fn get", &on("arm7", &["fn", "get", "0x8000054"]));
    assert_eq!(f["size"], 4, "adds r0,#2; bx lr: {f}");
    // Bytes nothing is found in: what to do is said.
    std::fs::write(ws().join("bytes.bin"), [0x89, 0xc8, 0xc3, 0x90]).unwrap();
    let o = gd(&["open", "bytes.bin", "--language", "x86:LE:32:default"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success() && err.contains("gd fn gaps"), "{err}");
}
