//! The Linux kernel's images and modules: what the kernel fills in when it
//! loads them, and their types.

use serde_json::json;

use crate::harness::*;

#[test]
fn linux() {
    subject(
        "linux",
        &[],
        phases![kernel, linked, variants, undefined, prefixed, btf],
    );
}

/// Linux's tables: a function goes on after a warning's trap, not after
/// `BUG()`'s, and to where a static key or a fault leads; the C has the
/// first, with what the registers held, and says that it lacks the others.
/// The symbols say how far each function goes, `warned.cold` with it.
fn kernel() {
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
