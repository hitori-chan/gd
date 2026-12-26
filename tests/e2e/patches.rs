//! Patches, and what code is after them and `fn noret`, taken back in any
//! order.

use serde_json::{Value as Json, json};

use crate::harness::*;

#[test]
fn patches() {
    subject(
        "patches",
        &[],
        phases![
            patched_code,
            patched_arm,
            patched_back,
            read_again,
            kept_behind,
            patched_ways,
            patched_parts,
            patched_slots
        ],
    );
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
    gd_ok(&["open", "ports.obj", "--name", "coff"]);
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

/// The same on arm64 Windows, whose functions have parts elsewhere that they
/// go to by a register: code one lost and a patch led into another's, a
/// return behind what never does, and the register written over.
fn patched_parts() {
    gd_ok(&["open", "win_aarch64.dll"]);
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
