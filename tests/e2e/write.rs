//! What changes a program, outlives its bridge, and is exported.

use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

use serde_json::{Value as Json, json};

use crate::harness::*;

#[test]
fn write() {
    subject(
        "write",
        &["hello"],
        phases![
            mutations,
            project_lock,
            binary_export,
            patched_code,
            patched_arm,
            assembled,
            patched_back,
            odd_names,
            narrowed,
            named,
            export
        ],
    );
}

fn mutations() {
    json_obj("tag add", &gd_ok(&["tag", "add", "main", "e2e-tag"]));
    let r = rows(&gd_ok(&["tag", "ls"]));
    assert!(
        r.iter()
            .any(|r| r["loc"] == "main" && r["tags"].to_string().contains("e2e-tag")),
        "tag ls: {r:?}"
    );
    assert!(
        gd_ok(&["tag", "ls", "e2e-tag"]).contains("\"main\""),
        "tag ls TAG lists its functions"
    );
    assert!(gd_ok(&["tag", "ls", "no-such-tag"]).trim().is_empty());
    // An address that is no function's start: an instruction, data.
    gd_ok(&["tag", "add", "main+4", "e2e-tag", "e2e-too"]);
    gd_ok(&["tag", "add", "0x404010", "e2e-data"]);
    let tagged = || -> Vec<String> {
        let r = rows(&gd_ok(&["tag", "ls"]));
        let row = |r: &Json| format!("{} {}", r["loc"].as_str().unwrap_or(""), r["tags"]);
        r.iter().map(row).collect()
    };
    let all = tagged();
    assert!(
        all.contains(&r#"main ["e2e-tag"]"#.to_string())
            && all.contains(&r#"main+0x4 ["e2e-tag","e2e-too"]"#.to_string())
            && all.len() == 3,
        "tag ls: {all:?}"
    );
    gd_ok(&["tag", "rm", "main+4", "e2e-tag"]);
    assert!(tagged().contains(&r#"main+0x4 ["e2e-too"]"#.to_string()));
    gd_ok(&["tag", "rm", "main+4"]);
    gd_ok(&["tag", "rm", "0x404010"]);
    assert_eq!(tagged(), [r#"main ["e2e-tag"]"#]);
    let out = gd_ok(&["cg", "callees", "main", "-o", "json"]);
    let v: Json = serde_json::from_str(&out).unwrap();
    assert!(
        v.as_array()
            .is_some_and(|c| c.iter().any(|r| r["name"] == "compute")),
        "cg callees: {out}"
    );
    let v: Json = serde_json::from_str(&gd_ok(&["info", "--stats", "--json"])).unwrap();
    assert!(
        v["xrefs"].as_u64() > Some(0) && v["compiler"].is_string(),
        "info --stats: {v}"
    );

    json_obj("cmt set", &gd_ok(&["cmt", "set", "main", "e2e comment"]));
    let r = first_row(&gd_ok(&["cmt", "ls", "e2e comment"]));
    assert_eq!(r["loc"], "main", "cmt ls: {r}");
    // `name+0x…` is an address, never snapped to the function entry.
    let r = rows(&gd_ok(&["dis", "main", "-n", "2", "-o", "jsonl"]));
    let second = format!(
        "main+{:#x}",
        hex(r[1]["address"].as_str().unwrap()) - hex(r[0]["address"].as_str().unwrap())
    );
    gd_ok(&["cmt", "set", &second, "offset comment"]);
    let r = first_row(&gd_ok(&["cmt", "ls", "offset comment"]));
    assert_eq!(
        hex(r["address"].as_str().unwrap()),
        hex(first_row(&gd_ok(&["addr", &second]))["address"]
            .as_str()
            .unwrap()),
        "comment at {second}: {r}"
    );
    // Inside an instruction `dis` has no line for one: on that, and said.
    let inside = format!("{second}+1");
    let out = gd(&["cmt", "set", &inside, "inside comment"]);
    let note = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success() && note.contains("inside the instruction at"),
        "cmt set {inside}: {note}"
    );
    assert!(gd_ok(&["dis", "main"]).contains("inside comment"));
    gd_ok(&["cmt", "rm", &inside]);
    assert!(!gd_ok(&["cmt", "ls"]).contains("inside comment"));
    // xref targets are literal: an address inside main is not main.
    let count = |args: &[&str]| -> u64 {
        gd_ok(&[args, &["--count"]].concat())
            .trim()
            .parse()
            .unwrap()
    };
    assert!(count(&["xref", "to", "main"]) > 0, "main has referrers");
    assert_eq!(count(&["xref", "to", &second]), 0, "{second} is not main");

    // Undo takes back the last write; redo makes it again.
    gd_ok(&["cmt", "set", "compute", "undo me"]);
    assert!(!rows(&gd_ok(&["undo", "--list"])).is_empty(), "undo --list");
    gd_ok(&["undo"]);
    assert!(gd_ok(&["cmt", "ls", "undo me"]).trim().is_empty(), "undone");
    gd_ok(&["undo", "--redo"]);
    assert!(
        gd_ok(&["cmt", "ls", "undo me"]).contains("compute"),
        "redone"
    );

    // Locals: rename and retype.
    let param = rows(&gd_ok(&["lvar", "ls", "compute"]))
        .into_iter()
        .find(|v| v["kind"] == "arg")
        .and_then(|v| v["name"].as_str().map(str::to_string))
        .expect("an argument");
    gd_ok(&["lvar", "rename", "compute", &param, "e2e_count"]);
    gd_ok(&["lvar", "retype", "compute", "e2e_count", "int"]);
    let v = rows(&gd_ok(&["lvar", "ls", "compute"]))
        .into_iter()
        .find(|v| v["name"] == "e2e_count")
        .unwrap_or_default();
    assert_eq!(v["type"], "int", "lvar rename + retype: {v}");
    assert!(gd_ok(&["dec", "compute"]).contains("e2e_count"));

    // A comment on one stays through what else is set of it.
    let comment = |var: &str| {
        let all = rows(&gd_ok(&["lvar", "ls", "compute"]));
        let v = all.into_iter().find(|v| v["name"] == var);
        v.map_or(Json::Null, |v| v["comment"].clone())
    };
    gd_ok(&["lvar", "cmt", "compute", "a1", "how many\nthere are"]);
    gd_ok(&["lvar", "cmt", "compute", "uVar1", "the sum"]);
    let c = gd_ok(&["dec", "compute", "-o", "c"]);
    for (line, note) in [
        ("e2e_count", ")  // e2e_count: how many there are"),
        (" uVar1", ";  // the sum"),
    ] {
        let has = |l: &str| l.contains(line) && l.ends_with(note);
        assert!(c.lines().any(has), "{note} in\n{c}");
    }
    let found = gd_ok(&["find", "c", "the sum"]);
    assert!(found.contains("compute"), "find c: {found}");
    let r = rows(&gd_ok(&["find", "c", "--regex", r"^\s*return.*;$"]));
    assert!(r.len() > 2, "find c: a line's start and end: {r:?}");
    gd_ok(&["lvar", "rename", "compute", "uVar1", "e2e_sum"]);
    gd_ok(&["lvar", "retype", "compute", "e2e_sum", "uint"]);
    assert_eq!(comment("e2e_sum"), "the sum");
    gd_ok(&["lvar", "rename", "compute", "a1", "e2e_n"]);
    assert_eq!(comment("e2e_n"), "how many\nthere are");
    gd_ok(&["type", "apply", "compute", "int compute(int e2e_n, int b)"]);
    assert_eq!(comment("e2e_n"), "how many\nthere are", "a prototype");
    gd_ok(&["lvar", "cmt", "compute", "e2e_sum", ""]);
    assert_eq!(comment("e2e_sum"), Json::Null, "removed");
    let (code, err) = gd_err(&["lvar", "cmt", "compute", "e2e_sum", ""]);
    assert!(code == Some(1) && err.contains("has no comment"), "{err}");

    // Types: expressions, C typedefs, enums with hex values, structs.
    gd_ok(&["type", "create", "uint[8]"]);
    gd_ok(&["type", "create", "typedef unsigned int e2e_word;"]);
    let t = json_obj("type get", &gd_ok(&["type", "get", "e2e_word"]));
    assert!(t.to_string().contains("typedef"), "typedef from C: {t}");
    let out = gd_ok(&[
        "type",
        "create",
        "enum e2e_flags { A = 0x10, B = 0x20 };",
        "-o",
        "compact",
    ]);
    assert_eq!(out.trim(), "created e2e_flags", "type create: {out}");
    let t = json_obj("type get", &gd_ok(&["type", "get", "e2e_flags"]));
    assert_eq!(t["values"], json!({"A": 16, "B": 32}), "enum values: {t}");
    gd_ok(&["type", "create", "struct e2e_s { int a; char *b; };"]);
    // A member at an offset: the C struct's layout fixed first.
    gd_ok(&["type", "field", "e2e_s", "0x10", "extra", "int"]);
    let c = gd_ok(&["type", "get", "e2e_s", "-o", "compact"]);
    assert!(
        c.contains("int extra; // 0x10") && c.contains("}; // size 0x14"),
        "type get, C:\n{c}"
    );
    gd_ok(&["type", "field", "e2e_s", "0x10", "--rm"]);
    // C naming a type of the program's by its tag uses it as it is.
    gd_ok(&[
        "type",
        "create",
        "struct e2e_h { struct e2e_s s; enum e2e_flags f; struct e2e_new *n; };",
    ]);
    let c = gd_ok(&[
        "type",
        "get",
        "e2e_s",
        "e2e_flags",
        "e2e_h",
        "-o",
        "compact",
    ]);
    assert!(
        c.contains("int a; // 0x0") && c.contains("A = 0x10") && c.contains("e2e_flags f; // 0x14"),
        "types named by their tags:\n{c}"
    );
    gd_ok(&["type", "rm", "e2e_h", "e2e_new"]);
    // Each type it makes is said, and none it only uses.
    let several = "typedef struct e2e_s e2e_t; enum e2e_on { ON }; struct e2e_two { e2e_t t; enum e2e_on on; e2e_word w; };";
    let d = json_obj("type create", &gd_ok(&["type", "create", several]));
    assert_eq!(
        d["created"],
        json!(["/e2e_t", "/e2e_on", "/e2e_two"]),
        "{d}"
    );
    // One that another has in it stays, also by a typedef.
    for t in ["e2e_on", "e2e_s"] {
        let (code, err) = gd_err(&["type", "rm", t]);
        assert!(
            code == Some(2) && err.contains("is in e2e_two,"),
            "{t}: {code:?} {err}"
        );
    }
    gd_ok(&["type", "rm", "e2e_on", "e2e_two", "e2e_t"]);
    laid_out();
    // An empty structure, filled member by member.
    gd_ok(&["type", "create", "struct e2e_fwd;"]);
    gd_ok(&["type", "field", "e2e_fwd", "0x8", "p", "char *"]);
    let c = gd_ok(&["type", "get", "e2e_fwd", "-o", "compact"]);
    assert!(
        c.contains("char *p; // 0x8") && c.contains("}; // size 0x10"),
        "type field on an empty structure:\n{c}"
    );
    // Undo steps name what they changed.
    let r = first_row(&gd_ok(&["undo", "--list"]));
    assert_eq!(r["write"], "Set member e2e_fwd+0x8", "undo --list: {r}");
    // A prototype applies to the function (add: main does not call it,
    // so later diffs of main see no change).
    let out = gd_ok(&[
        "type",
        "apply",
        "add",
        "int add(const struct e2e_s *s, int b)",
    ]);
    assert!(out.contains("e2e_s *"), "struct in a signature: {out}");
    // A calling convention in a prototype; one the program lacks is named.
    gd_ok(&[
        "type",
        "apply",
        "add",
        "int __stdcall add(const struct e2e_s *s, int b)",
    ]);
    let f = json_obj("fn get", &gd_ok(&["fn", "get", "add"]));
    assert_eq!(f["calling"], "__stdcall", "fn get: {f}");
    let (code, err) = gd_err(&["type", "apply", "add", "int __nocc add(int a, int b)"]);
    assert!(
        code == Some(2)
            && err.contains("tip: calling conventions here:")
            && err.contains("__stdcall"),
        "unknown convention: {err}"
    );
    // A name nothing has is not found, with the names close to it.
    let (code, err) = gd_err(&["sym", "rename", "comput", "e2e_x"]);
    assert!(
        code == Some(1)
            && err.contains("nothing named 'comput'")
            && err.contains("did you mean compute?"),
        "sym rename on a missing name: {err}"
    );
    let out = gd_ok(&["type", "ls", "--limit", "0"]);
    assert!(
        out.contains("\"e2e_s\"") && !out.contains("uint[8]"),
        "type ls:\n{out}"
    );
    gd_ok(&["type", "create", "typedef int e2e_f(int);"]);
    let r = rows(&gd_ok(&["type", "ls", "^e2e_f$"]));
    assert!(r.len() == 1 && r[0].get("size").is_none(), "type ls: {r:?}");
    let hidden = gd(&["type", "ls", "eh_frame_hdr"]);
    let note = String::from_utf8_lossy(&hidden.stderr);
    assert!(note.contains("left out, with --all"), "{note}");
    let (code, err) = gd_err(&["type", "rm", "uint"]);
    assert!(
        code == Some(2) && err.contains("it stays"),
        "{code:?} {err}"
    );
    let all = gd_ok(&["type", "ls", "--all", "--limit", "0"]);
    assert!(all.contains("uint[8]") && all.contains("eh_frame_hdr"));
    assert!(
        !out.contains("eh_frame_hdr"),
        "of Ghidra's own analysis: {out}"
    );

    // Patch the marker's first byte ('g' → 'q'), save, close: it stays.
    let (addr, _) = marker();
    json_obj("patch bytes", &gd_ok(&["patch", "bytes", &addr, "71"]));
    assert!(gd_ok(&["mem", "read", &addr, "1"]).contains("71"));
    let r = rows(&gd_ok(&["patch", "ls"]));
    assert!(
        r.len() == 1 && hex(r[0]["address"].as_str().unwrap()) == hex(&addr),
        "patch ls: {r:?}"
    );
    json_obj("save", &gd_ok(&["save"]));
    assert_eq!(
        msg("close", &gd_ok(&["close"])),
        format!("closed {} (saved)", project())
    );
}

/// What C says of a layout, as GCC has it; what gd can't follow is refused.
fn laid_out() {
    let create = |c: &str| gd_ok(&["type", "create", c]);
    let get = |t: &str| gd_ok(&["type", "get", t, "-o", "compact"]);
    create(
        "struct __attribute__((packed)) e2e_in { char a; int b; }; // __packed\n\
         enum __attribute__((__packed__)) e2e_small { SMALL };\n\
         typedef struct { char a; struct e2e_in b[3]; enum e2e_small s; int c; } \
         __attribute__((aligned(32))) e2e_out; // both",
    );
    let (inner, outer) = (get("e2e_in"), get("e2e_out"));
    assert!(
        inner.contains("int b; // 0x1") && inner.contains("size 0x5"),
        "{inner}"
    );
    assert!(
        outer.contains("s; // 0x10")
            && outer.contains("int c; // 0x14")
            && outer.contains("size 0x20"),
        "{outer}"
    );
    let (code, err) = gd_err(&[
        "type",
        "create",
        "struct e2e_no { char a; int b __attribute__((packed)); };",
    ]);
    assert!(
        code == Some(2) && err.contains("reads past `__attribute__((packed))`"),
        "{code:?} {err}"
    );
    // A type without a name doesn't go over another's.
    create("struct e2e_u { union { int i; char c; } u; int (*f)(int); };");
    let held = |t: &str| {
        let d = json_obj(t, &gd_ok(&["type", "get", t, "--json"]));
        let c = d["c"].as_str().unwrap();
        let of = |s: &str| {
            let from = c.find(s).unwrap_or_else(|| panic!("no {s} in {c}"));
            let name = c[from..].split_whitespace().next().unwrap();
            get(name)
        };
        [of("_union_"), of("_func_")]
    };
    let was = held("e2e_u");
    create("struct e2e_v { union { long i; double c; } u; void (*f)(char *); };");
    let other = held("e2e_v");
    assert_eq!(held("e2e_u"), was);
    assert!(other[0] != was[0] && other[1] != was[1], "{other:?}");
    gd_ok(&["undo", "-n", "2"]);
    // A member whose type was deleted in Ghidra's window: its bytes.
    let gone = "int tx = p.startTransaction(\"t\"); \
        ((Structure) p.getDataTypeManager().getDataType(\"/e2e_in\"))\
        .replaceAtOffset(1, BadDataType.dataType, 4, \"b\", null); p.endTransaction(tx, true); 1";
    gd_ok(&["java", gone]);
    let work = gd_ok(&["export"]);
    assert!(work.contains("__at(0x1) undefined1 b[4];"), "{work}");
    gd_ok(&["undo", "-n", "2"]);
}

fn project_lock() {
    // A project another Ghidra holds is refused, its lock never deleted:
    // this process takes Ghidra's POSIX record lock on `<name>.lock~`.
    use std::os::fd::AsRawFd;
    let lock_path = base().join("projects").join(format!("{}.lock~", project()));
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as _;
    fl.l_whence = libc::SEEK_SET as _;
    assert_eq!(
        unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETLK, &fl) },
        0,
        "take the test lock"
    );
    let (_, err) = gd_err(&["fn", "ls", "--count"]);
    assert!(
        err.contains(&format!("locked by pid {}", std::process::id()))
            && err.contains("tip: another Ghidra holds it"),
        "the lock's holder: {err}"
    );
    assert!(lock_path.exists(), "a held lock is never deleted");
    drop(lock);

    // A new bridge: what was saved is there.
    let (addr, _) = marker();
    assert!(gd_ok(&["tag", "ls", "e2e-tag"]).contains("main"), "tag");
    assert!(
        gd_ok(&["cmt", "ls", "e2e comment"]).contains("main"),
        "comment"
    );
    assert!(gd_ok(&["mem", "read", &addr, "1"]).contains("71"), "patch");
}

fn binary_export() {
    // The imported file with the patches applied.
    let (_, offset) = marker();
    let original = std::fs::read(ws().join("hello")).unwrap();
    let exported = base().join("export.bin");
    let d = json_obj(
        "patch export",
        &gd_ok(&["patch", "export", exported.to_str().unwrap()]),
    );
    assert_eq!(d["patches"], 1, "patch export: {d}");
    let bytes = std::fs::read(&exported).unwrap();
    assert_eq!(bytes.len(), original.len(), "the file's size");
    let differ: Vec<usize> = (0..bytes.len())
        .filter(|&i| bytes[i] != original[i])
        .collect();
    assert_eq!(differ, [offset], "only the patched byte differs");
    assert_eq!(bytes[offset], 0x71);
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode();
    assert_eq!(mode(&exported), mode(&ws().join("hello")), "it still runs");
    // Nothing is written over unasked, and the imported file never.
    let to = exported.to_str().unwrap();
    let (code, err) = gd_err(&["patch", "export", to]);
    assert!(
        code == Some(2) && err.contains("is there already") && err.contains("--force"),
        "{code:?} {err}"
    );
    gd_ok(&["patch", "export", to, "--force"]);
    let (code, err) = gd_err(&["patch", "export", "hello", "--force"]);
    assert!(
        code == Some(2) && err.contains("was imported from"),
        "{code:?} {err}"
    );
    assert_eq!(std::fs::read(ws().join("hello")).unwrap(), original);
}

/// A patch over code: what comes behind is read again as far as it moves,
/// and `patch rm` brings back what was known of the instructions, too.
fn patched_code() {
    gd_ok(&["open", "hello", "--name", "pc"]);
    let pc = |args: &[&str]| on("pc", args);
    let all = || {
        let dis = pc(&["dis", "main", "-o", "jsonl"]);
        let from = pc(&["xref", "from", "main"]);
        [dis, from, pc(&["dec", "main"])].join("\n")
    };
    let text = |at: &str, n: &str| -> Vec<String> {
        let line = |r: &Json| {
            let words = r["operands"].as_array().into_iter().flatten();
            let operands: Vec<_> = words.filter_map(Json::as_str).collect();
            let of = |k: &str| r[k].as_str().unwrap().to_string();
            format!(
                "{} {} {}",
                of("address"),
                of("mnemonic"),
                operands.join(",")
            )
        };
        let all = rows(&pc(&["dis", at, "-n", n, "-o", "jsonl"]));
        all.iter().map(line).collect()
    };
    let undo = |at: &str, bytes: u64, were: &str| {
        let d = json_obj("patch rm", &pc(&["patch", "rm", at]));
        assert_eq!(d["reverted"], bytes, "{at}: {d}");
        assert_eq!(all(), were, "{at}: as it was");
        assert_eq!(pc(&["patch", "ls"]), "", "{at}: no patch left");
    };
    let were = all();
    // `push rbp` made `mov eax,imm32`, which takes the four bytes behind it.
    pc(&["patch", "bytes", "main", "b8"]);
    assert_eq!(
        text("main", "3"),
        [
            "004011a1 MOV EAX,0x48e58948",
            "004011a6 SUB ESP,0x10",
            "004011a9 MOV ESI,0x15"
        ]
    );
    undo("main", 1, &were);
    // Several instructions, calls among them.
    pc(&["patch", "nop", "0x4011b3", "-n", "3"]);
    let nops = text("0x4011b3", "14");
    assert!(
        nops[..13].iter().all(|i| i.ends_with(" NOP ")) && nops[13].contains("MOV RSI,RAX"),
        "{nops:?}"
    );
    undo("0x4011b3", 13, &were);
    // A number has the size of the processor's mode: behind the prefix 66h
    // the shorter `CALL` goes elsewhere. And what Ghidra reads past is said:
    // the registers that an AVX instruction doesn't have. The bytes are LLVM's.
    for (insn, bytes) in [
        ("CALL 0x40116a", "e8c4ffffff"),
        ("MOVSB.REP RDI,RSI", "f3a4"),
        ("JMP 0x40126a", "e9c4000000"),
        ("PUSH 0x1234", "6834120000"),
        ("MOV AX,1", "66b80100"),
        ("MOV R10,qword ptr FS:[0x28]", "644c8b142528000000"),
        ("MOVMSKPS ESI,XMM4", "0f50f4"),
        ("VMOVDQU XMM0,xmmword ptr [R10]", "c4c17a6f02"),
        ("KMOVB K1,R11D", "c4c17992cb"),
        ("VPADDQ YMM16,YMM16,YMM1", "62e1fd20d4c1"),
        ("VPSRLQ YMM30,YMM6,0x2c", "62f18d2073d62c"),
    ] {
        let d = json_obj("patch asm", &pc(&["patch", "asm", "0x4011a1", insn]));
        assert!(
            d["bytes"].as_str().unwrap().starts_with(bytes),
            "{insn}: {d}"
        );
        pc(&["patch", "rm", "0x4011a1", "13"]);
        assert_eq!(all(), were, "{insn}");
    }
    // One patch, though a byte between is the file's.
    pc(&["patch", "bytes", "0x4011a9", "be 16 00 00 00 bf 16"]);
    let r = rows(&pc(&["patch", "ls"]));
    assert!(
        r.len() == 1 && r[0]["size"] == 6 && r[0]["patched"] == "16 00 00 00 bf 16",
        "{r:?}"
    );
    undo("0x4011a9", 6, &were);
    // What is no instruction is said, and read again when its bytes are back,
    // a part of them first.
    let unread = |at: &str, bytes: &str, said: &str| {
        let o = gd(&["-d", "pc", "patch", "bytes", at, bytes]);
        let note = String::from_utf8_lossy(&o.stderr);
        assert!(note.contains(said), "{note}");
    };
    unread(
        "0x4011e2",
        "06 06",
        "2 bytes of what was code there are no instruction now, from 004011e2 on",
    );
    pc(&["patch", "rm", "0x4011e3", "1"]);
    assert_eq!(text("0x4011e3", "1"), ["004011e3 RET "]);
    undo("0x4011e2", 1, &were);
    unread(
        "0x4011e3",
        "06",
        "1 byte of what was code there is no instruction now, from 004011e3 on",
    );
    undo("0x4011e3", 1, &were);
    // An import's stub that goes nowhere keeps the import's name.
    unread(
        "0x401030",
        "31 c0 c3",
        "the stub at 00401030 goes elsewhere now: its callers still show printf",
    );
    undo("0x401030", 3, &were);
    // The fill behind a function, which a patch has an instruction take, or
    // is written over with it, is none again.
    let fill = || {
        [
            pc(&["dis", "0x401080", "-n", "8"]),
            pc(&["addr", "0x401085"]),
        ]
    };
    let filled = fill();
    for bytes in ["b8", "00 00 00 00"] {
        pc(&["patch", "bytes", "0x401084", bytes]);
        assert_ne!(fill(), filled, "{bytes}");
        pc(&["patch", "rm", "0x401084", "4"]);
        assert_eq!(fill(), filled, "{bytes}");
    }
    // Data beside the code keeps its type.
    pc(&["type", "apply", "0x401085", "uint"]);
    let data = || {
        let d = pc(&["mem", "data", "--start", "0x401085", "--end", "0x401088"]);
        (
            first_row(&d)["type"].clone(),
            first_row(&d)["value"].clone(),
        )
    };
    let typed = data();
    pc(&["patch", "bytes", "0x401084", "90 01 02 03 04"]);
    assert_eq!(data(), ("uint".into(), "0x4030201".into()));
    assert_eq!(text("0x401084", "1"), ["00401084 NOP "]);
    undo("0x401084", 5, &were);
    assert_eq!(data(), typed);
    pc(&["undo"]);
    assert_eq!(text("0x401084", "1"), ["00401084 NOP "]);
    undo("0x401084", 5, &were);

    // A call that never returns ends its function: what only the code behind
    // it calls stays, and the function is whole again with `--off`.
    let functions = || pc(&["fn", "ls", "--fields", "address,size,name"]);
    let before = functions();
    pc(&["cmt", "set", "0x4011c3", "behind the call"]);
    let listed = pc(&["dis", "main"]);
    pc(&["fn", "noret", "msg"]);
    let short = all();
    assert_eq!(rows(&pc(&["cmt", "ls", "behind the call"])).len(), 1);
    assert!(!short.contains("printf"), "ends at the call:\n{short}");
    assert!(functions().contains("printf"), "{}", functions());
    // Written over and back, the call still doesn't return.
    pc(&["patch", "nop", "0x4011bb"]);
    undo("0x4011bb", 5, &short);
    pc(&["fn", "noret", "msg", "--off"]);
    assert_eq!(pc(&["dis", "main"]), listed);
    pc(&["cmt", "rm", "0x4011c3"]);
    assert_eq!((functions(), all()), (before, were));
    let set = pc(&["export"]);
    assert!(!set.contains("fn rm"), "{set}");

    // Over data, a patch is what was written, though some of it is as it was.
    pc(&["patch", "bytes", "0x402004", "67 00 2d 01 32"]);
    assert_eq!(rows(&pc(&["patch", "ls"])).len(), 1);
    let d = json_obj("patch rm", &pc(&["patch", "rm", "0x402004"]));
    assert_eq!(d["reverted"], 3, "{d}");
    assert_eq!(pc(&["patch", "ls"]), "");

    // A function's name goes, not the function; one Ghidra makes up stays.
    pc(&["sym", "rm", "compute"]);
    let f = json_obj("fn get", &pc(&["fn", "get", "0x40116a"]));
    assert_eq!(f["name"], "FUN_0040116a", "{f}");
    let (code, err) = gd_err(&["-d", "pc", "sym", "rm", "FUN_0040116a"]);
    assert!(
        code == Some(2) && err.contains("a name Ghidra makes up"),
        "{code:?} {err}"
    );
    gd_ok(&["rm", "pc", "--force"]);
}

/// A patch of a word that is no instruction, and of the constants behind the
/// code: what is between is read on words still.
fn patched_arm() {
    gd_ok(&["open", "vcalls_arm.o", "--name", "arm"]);
    let arm = |args: &[&str]| on("arm", args);
    let were = arm(&["dis", "hello"]);
    arm(&[
        "patch",
        "bytes",
        "0x10034",
        "f0ffffff 010080e2 0088bde8 11111111",
    ]);
    let code: Vec<Json> = rows(&arm(&["dis", "hello", "-o", "jsonl"]));
    let at = |r: &Json| r["address"].as_str().unwrap().to_string();
    let tail: Vec<_> = code[code.len() - 3..].iter().map(at).collect();
    assert_eq!(tail, ["00010030", "00010038", "0001003c"], "{code:?}");
    let pool = json_obj("addr", &arm(&["addr", "0x10040"]));
    assert!(pool["value"] == "0x11111111", "still data: {pool}");
    arm(&["patch", "rm", "0x10034"]);
    assert_eq!(arm(&["patch", "ls"]), "");
    assert_eq!(arm(&["dis", "hello"]), were);
}

/// A variable in a register keeps its place under a shorter type, also in a
/// program that has the longer.
fn narrowed() {
    let file = "unwind.so";
    let at = "0x00101090";
    gd_ok(&["open", file, "--name", "narrow"]);
    let run = |args: &[&str]| on("narrow", args);
    run(&["lvar", "rename", at, "iVar1", "got"]);
    run(&["lvar", "retype", at, "got", "char"]);
    let (c, work) = (run(&["dec", at]), run(&["export"]));
    assert!(c.contains("char got;"), "{c}");
    assert!(
        work.contains(&format!("lvar retype {at} AL:1@+0x26 char")),
        "{work}"
    );
    let saved = ws().join("narrow.gd");
    std::fs::write(&saved, &work).unwrap();
    gd_ok(&["open", file, "--name", "narrow", "--fresh"]);
    run(&["batch", saved.to_str().unwrap()]);
    assert_eq!((run(&["dec", at]), run(&["export"])), (c, work));
}

/// A name in an instruction is the one place in this file that has it, and
/// a number isn't read otherwise than gd prints it.
fn named() {
    gd_ok(&["open", "targets.so", "--name", "targets"]);
    gd_ok(&["open", "unwind.so", "--name", "named"]);
    let gone = "is in another file, and this one has no stub that goes there";
    let cell = "its address is at 0x";
    for (db, text, says) in [
        ("named", "CALL elsewhere", [gone, cell]),
        (
            "named",
            "CALL 00101050",
            ["is octal here", "write 0x00101050"],
        ),
        ("named", "MOV EAX,010", ["is octal here", "write 0x010"]),
        (
            "targets",
            "CALL grow",
            ["names several places: ", "write the address"],
        ),
    ] {
        let at = if db == "named" {
            "0x101090"
        } else {
            "0x1010e0"
        };
        let out = gd(&["-d", db, "patch", "asm", at, text]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && says.iter().all(|s| err.contains(s)),
            "{db}: {text}: {err}"
        );
        assert_eq!(on(db, &["patch", "ls"]), "", "{db}: {text}");
    }
    let d = &["-d", "targets", "patch", "asm", "0x1010e0", "CALL area"];
    let d = json_obj("a name", &gd_ok(d));
    assert!(
        d["bytes"].as_str().unwrap().starts_with("e8dbffffff"),
        "{d}"
    );
}

/// The bits that Ghidra leaves open are the processor's; what it may have
/// wrong is refused; and Ctrl-C stops its assembler. The bytes are LLVM's.
fn assembled() {
    for (file, name) in [
        ("ports_x86.o", "x86"),
        ("again_aarch64.o", "a64"),
        ("again_thumb.o", "t32"),
        ("plain_powerpc.o", "ppc"),
        ("ports_arm.so", "a32"),
    ] {
        gd_ok(&["open", file, "--name", name]);
    }
    let asm = |name: &str, text: &str| {
        let at = if name == "a64" { "0x100000" } else { "0x10000" };
        gd(&["-d", name, "patch", "asm", at, text, "--json"])
    };
    for (name, text, bytes) in [
        ("x86", "PUSH 0x300", "6800030000"),
        ("x86", "NOP dword ptr [EAX]", "0f1f00"),
        ("x86", "MOVMSKPS EBX,XMM0", "0f50d8"),
        ("x86", "VMOVDQA xmmword ptr [EDX + 0x10],XMM1", "c5f97f4a10"),
        ("a64", "ldaxr x4,[x1]", "24fc5fc8"),
        ("a64", "stlxr w27,xzr,[x2]", "5ffc1bc8"),
        ("a64", "ldxp x6,x13,[x29]", "a6377fc8"),
        ("a64", "umulh x4,x4,x3", "847cc39b"),
        ("a64", "and w8,w0,#0x3", "08040012"),
        ("t32", "clz r1,r2", "b2fa82f1"),
        ("t32", "rbit r11,r2", "92faa2fb"),
        ("t32", "push.w {r4,r8,lr}", "2de91041"),
        ("t32", "it lt", "b8bf"),
        ("arm", "rev16 r3,r1", "b13fbfe6"),
        ("arm", "ldrexb r0,[r1]", "9f0fd1e1"),
    ] {
        let d = json_obj(text, &ok(&[text], asm(name, text)));
        let got = d["bytes"].as_str().unwrap().replace(' ', "");
        assert!(got.starts_with(bytes), "{name}: {text}: {got}");
        gd_ok(&["-d", name, "undo"]);
    }
    let bad = "fmlal v30.4S,v4.4H,v1.H[0x1]";
    let out = asm("a64", bad);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("doesn't know all of its bits"),
        "{bad}: {err}"
    );

    // `ori r0,r0,0x0`, which `dis` shows so
    gd_ok(&["-d", "ppc", "patch", "nop", "0x10000"]);
    let nop = rows(&on("ppc", &["patch", "ls"]));
    assert_eq!(nop[0]["patched"], "60 00 00 00", "{nop:?}");

    let long = "vld4.8 {d14[],d15[],d16[],d17[]},[r1]";
    let args = ["-d", "a32", "patch", "asm", "pick", long];
    let child = spawn(&ws(), &args, &[], Stdio::null());
    wait_for_jobs(1);
    interrupt(child);
    wait_for_jobs(0);
}

/// What `patch rm` has to know of the code around: on MIPS, that a branch's
/// delay slot is its own, and code on words; on Thumb, a switch's table
/// between the code, and that a stub jumps to what never returns. The C of
/// a function comes though nothing leads to its switch any more.
fn patched_back() {
    for (file, name) in [("again_mips.o", "slots"), ("unwind_arm.so", "thumb")] {
        gd_ok(&["open", file, "--name", name]);
        assert_eq!(on(name, &["patch", "ls"]), "", "{file}: no patch yet");
    }
    for (name, f, at, bytes) in [
        ("slots", "f", "0x10070", "ffffffff"),
        ("slots", "f", "0x10072", "ffff"),
        ("slots", "f", "0x10072", "a727"),
        ("slots", "f", "0x10070", "00000000"),
        ("slots", "f", "0x1006c", "ffffffff"),
        ("slots", "f", "0x1006e", "ffffffff"),
        ("slots", "f", "0x10118", "00000000"),
        ("thumb", "kind", "0x2049a", "00000000"),
        ("thumb", "kind", "0x20498", "ffffffff"),
        ("thumb", "kind", "0x20498", "7047"),
        ("thumb", "0x20558", "0x20558", "00000000"),
    ] {
        let run = |args: &[&str]| on(name, args);
        let all = || [run(&["dis", f]), run(&["dec", f]), run(&["mem", "data"])];
        let were = all();
        run(&["patch", "bytes", at, bytes]);
        assert_ne!(all()[0], were[0], "{name}: {at} {bytes}");
        run(&["patch", "rm", at]);
        assert_eq!(all(), were, "{name}: {at} {bytes}");
    }
}

/// Names that read as something else (tests/fixtures/odd.s): an address as gd
/// prints one is always that, with a note; and an export says what it means.
fn odd_names() {
    gd_ok(&["open", "odd.o"]);
    let odd = |args: &[&str]| gd_ok(&[&["-d", "odd"], args].concat());
    let (at, there) = ("0x00100000", "00100006");
    for (args, says) in [
        (&["dec", at][..], "return 1;"),
        (&["dis", there, "-n", "1"], "EAX, 0x2"),
        (&["mem", "read", at, "2"], "b801"),
    ] {
        let out = gd(&[&["-d", "odd"], args].concat());
        let err = String::from_utf8_lossy(&out.stderr);
        let said = args
            .iter()
            .find(|a| a.starts_with("00") || a.starts_with("0x"));
        let note = format!(
            "{} is the address, not what has that name at",
            said.unwrap()
        );
        assert!(err.contains(&note), "{args:?}: {err}");
        assert!(ok(args, out).contains(says), "{args:?}");
    }
    odd(&["patch", "nop", at]);
    let patched = rows(&odd(&["patch", "ls"]));
    assert_eq!(patched[0]["address"], "00100000", "{patched:?}");
    odd(&["patch", "rm", at]);

    odd(&["sym", "rename", at, "good"]);
    odd(&["fn", "noret", "--", "--off"]);
    let set = || {
        odd(&["export"])
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let work = set();
    assert_eq!(work, "sym rename 0x00100000 good\nfn noret -- --off");
    let functions = || odd(&["fn", "ls", "--fields", "address,size,name,noret"]);
    let were = functions();
    let file = ws().join("odd.gd");
    std::fs::write(&file, &work).unwrap();
    gd_ok(&["open", "odd.o", "--fresh"]);
    assert_ne!(functions(), were);
    odd(&["batch", file.to_str().unwrap()]);
    assert_eq!((functions(), set()), (were, work));
    odd(&["fn", "noret", "--off", "--", "--off"]);
    assert_eq!(set(), "sym rename 0x00100000 good");
}

/// `export`: what was set, as commands that set it again.
fn export() {
    gd_ok(&["open", "hello", "--name", "ex"]);
    let ex = |args: &[&str]| gd_ok(&[&["-d", "ex"], args].concat());
    let lines = |text: &str| -> Vec<String> { text.lines().map(str::to_string).collect() };
    let none = ex(&["export"]);
    assert!(
        none.starts_with("# gd export of ex (sha256 ") && lines(&none).len() == 1,
        "an untouched program: {none}"
    );
    let add = ex(&["fn", "ls", "add", "-o", "ids"]).trim().to_string();
    let msg_fn = ex(&["fn", "ls", "msg", "-o", "ids"]).trim().to_string();
    let glob = ex(&[
        "mem",
        "map",
        "-f",
        "name = \".data\"",
        "--fields",
        "start",
        "-o",
        "ids",
    ]);
    for args in [
        &["patch", "bytes", &msg_fn, "9090"][..],
        &["fn", "rm", "register_tm_clones"],
        &["fn", "rm", "frame_dummy"], // a thunk of it, which stayed
        &["fn", "create", "0x4010c0", "--end", "0x4010cb"],
        &["fn", "create", "0x401151"], // in `mul`
        &["type", "create", "enum ex_mode { OFF = 0, BAD = -1 };"],
        &[
            "type",
            "create",
            "struct ex_node { struct ex_node *next; char name[12]; unsigned lo : 3; unsigned hi : 5; };",
        ],
        &["type", "create", "typedef int (*ex_cb)(void *ctx, int n);"],
        &[
            "type",
            "create",
            "struct ex_all { struct ex_node first; enum ex_mode mode; ex_cb cb; struct ex_all *self; };",
        ],
        &[
            "type",
            "create",
            "union ex_any { unsigned bits : 3; unsigned more : 9; int whole; };",
        ],
        &["type", "field", "ex_all", "0x60", "late", "ex_node *[2]"],
        // each holds or points to the other; an array without a length
        &[
            "type",
            "create",
            "struct ex_ring { struct ex_link *link; }; struct ex_link { struct ex_ring ring; char rest[]; };",
        ],
        // names that aren't C's
        &[
            "type",
            "create",
            "struct __fixed(8) `ex pair<int, int>` { int a; int b; };",
        ],
        &[
            "type",
            "create",
            "typedef `ex pair<int, int>` *`ex; ptr`[2];",
        ],
        &["sym", "rename", "add", "sum_two"],
        &["sym", "rename", glob.trim(), "ex_data"],
        &[
            "type",
            "apply",
            "sum_two",
            "int sum_two(ex_all *all, int b)",
        ],
        &["type", "apply", "ex_data", "uint"],
        &["lvar", "rename", "compute", "iVar1", "total"],
        &["lvar", "cmt", "compute", "total", "of \"both\"\nor -1"],
        &["lvar", "cmt", "sum_two", "a2", "--", "-1 if none"],
        &["cmt", "set", &add, "it's \"two\"\nlines"],
        &["cmt", "set", "compute", "adds", "--kind", "func"],
        &["cmt", "set", "main", "--", "-1 on error"],
        &["tag", "add", "sum_two", "todo", "hw.power"],
        &["tag", "add", "compute+4", "todo"],
    ] {
        ex(args);
    }
    let c = ex(&["type", "get", "ex_mode", "-o", "compact"]);
    assert!(c.contains("BAD = -0x1"), "a negative value: {c}");
    let file = ws().join("out/ex.gd");
    let to = file.to_str().unwrap();
    let said = json_obj("export", &ex(&["export", "--out", to]));
    assert!(said["commands"].as_u64().unwrap() > 15, "{said}");
    let first = std::fs::read_to_string(&file).unwrap();
    for want in [
        "fn rm 0x00401130\n",
        "fn rm 0x004010c0\n",
        "fn create 0x004010c0 --end 0x004010cb\n",
        "fn create 0x00401151\n",
        "struct __fixed(0x70) ex_all { __at(0x0) ex_node first; ",
        "__at(0x60) ex_node *late[2]; };'",
        "uint hi : 5;",
        "union __fixed(0x4) ex_any { uint bits : 3; uint more : 9; int whole; };",
        "enum __fixed(4) ex_mode { BAD = 0xffffffffffffffff, OFF = 0x0 };",
        "(ex_all *all, int b)'",
        "struct __fixed(0x8) ex_link { __at(0x0) ex_ring ring; __at(0x8) char rest[0]; };",
        "typedef `ex pair<int, int>` *`ex; ptr`[2];",
        " ex_data\n",
        " total\n",
        r#" $'of "both"\nor -1'"#,
        " a2 -- '-1 if none'\n",
        r#"--kind line $'it\'s "two"\nlines'"#,
        " hw.power todo\n",
        "tag add 0x0040116e todo\n",
    ] {
        assert!(first.contains(want), "{want} in the export:\n{first}");
    }

    // Another analysis takes none of it for its own, and leaves the
    // functions as they were: the one removed, one with an end of its own,
    // one inside another's code.
    let functions = || ex(&["fn", "ls", "--fields", "address,size"]);
    let were = functions();
    ex(&["open", "ex", "--analyze"]);
    assert_eq!(ex(&["export"]), first, "after another analysis");
    assert_eq!(functions(), were, "after another analysis");
    // Nor does one that Ctrl-C ends when it has made some again.
    let ended = (0..10).any(|_| {
        let mut again = spawn(&ws(), &["open", "ex", "--analyze"], &[], Stdio::null());
        while again.try_wait().unwrap().is_none() {
            let st = first_row(&gd_ok(&["status", "-o", "jsonl"]));
            let doing = st["doing"].as_str().unwrap_or_default();
            if doing.contains("recovering") || doing.contains("pass 2") {
                return interrupted(again);
            }
        }
        false
    });
    assert!(ended, "each analysis was done before it was interrupted");
    wait_for_jobs(0);
    assert_eq!(ex(&["export"]), first, "after one cut short");
    assert_eq!(functions(), were, "after one cut short");

    // On a new import: the same commands, the same settings.
    ex(&["open", "ex", "--fresh"]);
    assert_eq!(ex(&["export"]), none, "a new import has none");
    ex(&["batch", to]);
    assert_eq!(ex(&["export"]), first, "export, batch, export");
    let c = ex(&["dec", "compute", "-o", "c"]);
    assert!(c.contains("total = sum_two("), "{c}");

    // A patch over a function's first instruction leaves the function and
    // all that was set on it, and so does taking it back.
    let was = ex(&["fn", "get", "compute"]);
    ex(&["patch", "nop", "compute"]);
    let others = |all: &str| -> Vec<String> {
        let mut all = lines(all);
        all.retain(|l| !l.starts_with("patch bytes "));
        all
    };
    assert_eq!(others(&ex(&["export"])), others(&first), "patched");
    assert_eq!(ex(&["fn", "get", "compute"]), was, "patched");
    ex(&["patch", "rm", "compute"]);
    assert_eq!(ex(&["export"]), first, "taken back");
    assert_eq!(ex(&["fn", "get", "compute"]), was, "taken back");
    assert_eq!(ex(&["dec", "compute", "-o", "c"]), c, "taken back");

    // A write that is refused is no step to undo.
    let steps = || rows(&ex(&["undo", "--list"])).len();
    let before = steps();
    for args in [
        &["patch", "nop", "0x404008"][..],     // data
        &["patch", "bytes", "0x404018", "90"], // no bytes in the file
        &["patch", "asm", "compute", "nop; no such thing"],
        &["type", "create", "struct ex_bad { no_such_type x; };"],
        &["type", "apply", "compute", "int compute(no_such_type *)"],
        &["fn", "create", "0x404008"],
        &["lvar", "rename", "compute", "no_such_var", "x"],
        &["lvar", "rename", "compute", "iVar1", ""],
        &["type", "field", "ex_all", "0x68", "", "int"],
        &["sym", "rename", "compute", ""],
    ] {
        let out = gd(&[&["-d", "ex"], args].concat());
        assert!(!out.status.success(), "{args:?} was taken");
        assert_eq!(steps(), before, "{args:?} left a step");
    }

    // One replaced again: gd kept what was set, and says where.
    let again = gd(&["-d", "ex", "open", "ex", "--fresh"]);
    let err = String::from_utf8_lossy(&again.stderr);
    let n = first.lines().filter(|l| !l.starts_with('#')).count();
    let said = format!("ex held {n} settings: `gd -d ex batch ");
    let (_, file) = err.split_once(&said).unwrap_or_else(|| panic!("{err}"));
    let (file, _) = file.split_once("` sets them again").unwrap();
    assert_eq!(std::fs::read_to_string(file).unwrap(), first);
    ex(&["batch", file]);

    // Over a file that holds more: only with --force.
    ex(&["sym", "rename", &add, "sum_2"]);
    ex(&["export", "--out", to]);
    ex(&["tag", "rm", "sum_2"]);
    let (code, err) = gd_err(&["-d", "ex", "export", "--out", to]);
    assert!(
        code == Some(2)
            && err.contains("holds 1 setting ex lacks (1 tag add)")
            && err.contains("--force"),
        "{err}"
    );
    ex(&["export", "--out", to, "--force"]);
    std::fs::write(ws().join("notes.txt"), "mine").unwrap();
    let (_, err) = gd_err(&["export", "--out", "notes.txt"]);
    assert!(err.contains("notes.txt is not an export"), "{err}");

    // One that holds work isn't deleted unasked.
    let (code, err) = gd_err(&["rm", "ex"]);
    assert!(
        code == Some(1)
            && err.contains("error: ex holds ")
            && err.contains(" settings:\n  patch bytes 0x")
            && err.contains("tip: `gd -d ex export --out FILE` keeps them")
            && err.contains("tip: `gd rm ex --force` deletes it all the same"),
        "{err}"
    );
    gd_ok(&["rm", "ex", "--force"]);
}
