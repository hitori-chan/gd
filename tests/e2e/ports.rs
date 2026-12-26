//! What Ghidra's loaders and analysis leave undone on targets of all kinds
//! (tests/fixtures/ports.c), code nothing refers to, and what the unwind
//! tables tell of it (tests/fixtures/unwind.cpp, parts.c, tails.cpp).

use serde_json::Value as Json;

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
            fatal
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
