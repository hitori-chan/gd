//! `patch asm`: the bytes, and what a name in the text stands for. Ghidra
//! builds an assembler for each processor, which takes most of the time.

use std::process::Stdio;

use crate::harness::*;

#[test]
fn assembler() {
    subject("assembler", &[], phases![assembled, named]);
}

/// The bits that Ghidra leaves open are the processor's; what it may have
/// wrong is refused; and Ctrl-C stops its assembler. The bytes are LLVM's.
fn assembled() {
    for (file, name) in [
        ("ports_x86.o", "x86"),
        ("vcalls_arm.o", "arm"),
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
