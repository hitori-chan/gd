//! Constants, registers, switch cases, code no function holds.

use crate::harness::*;

#[test]
fn search() {
    subject(
        "search",
        &[],
        phases![sysregs, constants, switch_cases, gaps],
    );
}

/// ARM64 code of no file format, at 0x100000: the program `arm`.
const ARM64: &[(usize, &[u32])] = &[
    (
        0x00,
        &[
            0xd538_d080, // mrs x0, tpidr_el1
            0xd518_d081, // msr tpidr_el1, x1
            0xd53d_f642, // mrs x2, s3_5_c15_c6_2
            0xd51d_f642, // msr s3_5_c15_c6_2, x2
            0xd538_4263, // mrs x3, pan
            0xd500_419f, // msr pan, #1
            0xd503_42df, // msr daifset, #2
            0xd65f_03c0, // ret
        ],
    ),
    (
        0x20,
        &[
            0xb000_0008, // adrp x8, 0x101000
            0xb941_1900, // ldr w0, [x8, #0x118]
            0xb000_0009, // adrp x9, 0x101000
            0x9104_8129, // add x9, x9, #0x120
            0xb945_5121, // ldr w1, [x9, #0x550]
            0x5280_aa02, // mov w2, #0x550
            0x528a_cf03, // mov w3, #0x5678
            0x72a2_4683, // movk w3, #0x1234, lsl #16
            0x5280_02a4, // mov w4, #0x15
            0xd65f_03c0, // ret
        ],
    ),
    (0x48, &[0x5280_02a0, 0xd65f_03c0]), // mov w0, #0x15; ret
    (
        0x50,
        &[
            0xd503_201f, // nop
            0xd503_201f, // nop
            0x3400_0080, // cbz w0, 0x100068
            0x5100_0400, // sub w0, w0, #1
            0x35ff_ffe0, // cbnz w0, 0x10005c
            0xd65f_03c0, // ret
            0x5280_00e0, // mov w0, #7
            0xd65f_03c0, // ret
            0x17ff_fff6, // b 0x100048
        ],
    ),
    (0x78, &[0x97ff_fffc, 0xd65f_03c0]), // bl 0x100068; ret
    (
        0x80,
        &[
            0x9140_4808, // add x8, x0, #0x12, lsl #12
            0xb10d_151f, // cmn x8, #0x345
            0xb943_4501, // ldr w1, [x8, #0x344]
            0xd65f_03c0, // ret
        ],
    ),
    // data
    (0x1000, &[0x1234_5678]),
    (0x1010, &[0xd538_d080]), // the first instruction's bytes
    (0x1020, &[0x15, 0x1234_5678]),
    (0x1040, &[0x15]),
    (0x1050, &[0xfedc_ba00, 0x98]), // 0x98fedcba, unaligned
];

/// `find sysreg` on that code: by name and by encoding, code alone.
fn sysregs() {
    let mut image = vec![0u8; 0x1200];
    for (at, words) in ARM64 {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        image[*at..at + bytes.len()].copy_from_slice(&bytes);
    }
    std::fs::write(ws().join("arm64.bin"), &image).unwrap();
    let raw = ["--language", "AARCH64:LE:64:v8A", "--base", "0x100000"];
    gd_ok(
        &[
            &["open", "arm64.bin", "--name", "arm", "--no-analyze"][..],
            &raw,
        ]
        .concat(),
    );
    on("arm", &["fn", "create", "0x100000"]);
    let find = |args: &[&str]| -> Vec<String> {
        rows(&on("arm", &[&["find", "sysreg"][..], args].concat()))
            .iter()
            .map(|r| {
                let of = |k: &str| r[k].as_str().unwrap_or("-");
                format!("{} {} {}", of("loc"), of("access"), of("encoding"))
            })
            .collect()
    };
    let read = "FUN_00100000 read S3_0_C13_C0_4";
    let write = "FUN_00100000+0x4 write S3_0_C13_C0_4";
    assert_eq!(find(&["TPIDR_EL1"]), [read, write]);
    assert_eq!(find(&["s3_0_c13_c0_4", "--read"]), [read]);
    assert_eq!(find(&["tpidr_el1", "--write"]), [write]);
    assert_eq!(find(&["TPIDR_EL1", "-f", "access = write"]), [write]);
    assert_eq!(
        find(&["S3_5_C15_C6_2"]),
        [
            "FUN_00100000+0x8 read S3_5_C15_C6_2",
            "FUN_00100000+0xc write S3_5_C15_C6_2"
        ]
    );
    assert_eq!(
        find(&["PAN"]),
        [
            "FUN_00100000+0x10 read S3_0_C4_C2_3",
            "FUN_00100000+0x14 write -"
        ]
    );
    let out = on("arm", &["find", "sysreg", "DAIFSet"]);
    assert!(
        first_row(&out)["text"]
            .as_str()
            .unwrap()
            .contains("DAIFSet"),
        "{out}"
    );
    let (code, err) = gd_err(&["-d", "arm", "find", "sysreg", "TPIDR_EL"]);
    assert!(
        code == Some(1) && err.contains("TPIDR_EL1"),
        "{code:?} {err}"
    );
    // A constant in more places than are listed: said.
    let sha1 = 0x5a82_7999_u32.to_le_bytes();
    let many = [&sha1[..], &[0; 12]].concat().repeat(20);
    std::fs::write(ws().join("sha1.bin"), many).unwrap();
    gd_ok(&[&["open", "sha1.bin", "--no-analyze"][..], &raw].concat());
    let o = gd(&["-d", "sha1", "find", "crypto"]);
    let (out, note) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    assert!(
        rows(&out).len() == 16 && note.contains("a constant's first 16 places in each block"),
        "{note} {out}"
    );
    gd_ok(&["open", "hello", "--no-analyze"]);
    let (code, err) = gd_err(&["-d", "hello", "find", "sysreg", "TPIDR_EL1"]);
    assert!(code == Some(2) && err.contains("x86"), "{code:?} {err}");
}

/// `find const` on the same code: every kind of place, and halves; a
/// switch's case in `switch.o`.
fn constants() {
    let shown = |db: &str, args: &[&str]| -> Vec<String> {
        rows(&on(db, &[&["find", "const"][..], args].concat()))
            .iter()
            .map(|r| {
                assert!(r["loc"].is_string(), "{r}");
                let of = |k: &str| r[k].as_str().map(|v| format!(" {v}")).unwrap_or_default();
                let at = r["address"].as_str().unwrap();
                format!("{at}{}{}{}", of("kind"), of("half"), of("register"))
            })
            .collect()
    };
    let find = |args: &[&str]| shown("arm", args);
    on("arm", &["fn", "create", "0x100020"]);
    on("arm", &["fn", "create", "0x100048"]);
    assert_eq!(
        find(&["0x550"]),
        ["00100030 displacement", "00100034 operand"]
    );
    assert_eq!(
        find(&["0x12345678"]),
        ["0010003c built w3", "00101000 data", "00101024 data"]
    );
    assert_eq!(
        find(&["0x12345678", "-f", "kind = built"]),
        ["0010003c built w3"]
    );
    assert_eq!(find(&["0x101118"]), ["00100024 address"]);
    assert_eq!(find(&["0x101120"]), ["0010002c address x9"]);
    assert_eq!(find(&["0x101670"]), ["00100030 address"]);
    // one added in two instructions, which is comparing with its negative;
    // an immediate its operand shifts is what it comes to
    on("arm", &["fn", "create", "0x100080"]);
    for v in ["0x12345", "-0x12345"] {
        assert_eq!(find(&[v]), ["00100084 operand"], "{v}");
    }
    assert_eq!(find(&["0x12344"]), ["00100088 displacement"]);
    assert_eq!(find(&["0x12000"]), ["00100080 operand"]);
    assert!(find(&["0x12"]).is_empty());
    // a small half counts near the other one alone
    assert_eq!(
        find(&["0x1234567800000015", "--halves"]),
        [
            "0010003c built high w3",
            "00100040 operand low",
            "00101000 data high",
            "00101020 data low",
            "00101024 data high"
        ]
    );
    // PowerPC's: the lower half added first, or the upper one flipped before
    // a comparison with the lower; not one with another register's
    let words = [
        0x3863_2000_u32, // addi r3, r3, 0x2000
        0x3c63_0001,     // addis r3, r3, 1
        0x4e80_0020,     // blr
        0x3863_2345,     // addi r3, r3, 0x2345
        0x3c63_0001,     // addis r3, r3, 1
        0x4e80_0020,     // blr
        0x6c64_0005,     // xoris r4, r3, 5
        0x2804_4321,     // cmplwi r4, 0x4321
        0x2805_4322,     // cmplwi r5, 0x4322
        0x4e80_0020,     // blr
    ];
    let bin = ws().join("halves.bin");
    std::fs::write(&bin, words.map(u32::to_be_bytes).concat()).unwrap();
    let raw = ["--language", "PowerPC:BE:32:default", "--base", "0x100000"];
    let open = ["open", bin.to_str().unwrap(), "--name", "halves"];
    gd_ok(&[&open[..], &raw].concat());
    for at in ["0x100000", "0x10000c", "0x100018"] {
        on("halves", &["fn", "create", at]);
    }
    let found = |v: &str| shown("halves", &[v]);
    assert_eq!(found("0x12000"), ["00100004 operand"]);
    assert_eq!(found("0x12345"), ["00100010 operand"]);
    assert_eq!(found("0x54321"), ["0010001c operand"]);
    assert!(found("0x54322").is_empty());
    let out = gd(&["-d", "arm", "find", "const", "0x98fedcba"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.stdout.is_empty() && err.contains("unaligned addresses in data are left out"),
        "{err}"
    );
    gd_ok(&["open", "switch.o", "--name", "switch"]);
    let r = rows(&on(
        "switch",
        &["find", "const", "0x43", "-f", "kind = case"],
    ));
    assert!(
        r.len() == 1 && fname(&r[0]).contains("dispatch") && r[0]["to"].is_string(),
        "{r:?}"
    );
}

/// `dec --case` on `switch.o`: by number, by an enum's member and by
/// character, with the labels it shares and its gotos' code.
fn switch_cases() {
    let dec = |f: &str, case: &str| on("switch", &["dec", f, "--case", case, "-o", "c"]);
    let shared = dec("dispatch", "0x43");
    assert!(
        shared.contains("switch(o) {")
            && shared.contains("\n--\n")
            && shared.contains("  case OP_OPEN:")
            && shared
                .lines()
                .any(|l| l.starts_with('>') && l.ends_with("case OP_CLOSE:"))
            && shared.contains("open or close")
            && !shared.contains("seek"),
        "{shared}"
    );
    assert_eq!(dec("dispatch", "OP_CLOSE"), shared);
    // its line numbers are those of the C as `--raw` prints it (after the
    // `// dispatch @ …` line)
    let all = on("switch", &["dec", "dispatch", "--raw", "-o", "c"]);
    let marked = shared.lines().find(|l| l.starts_with('>')).unwrap();
    let (n, line) = marked[1..].trim_start().split_once("  ").unwrap();
    assert_eq!(all.lines().nth(n.parse().unwrap()), Some(line), "{all}");
    // the label its goto goes to, which is in another case
    let write = dec("dispatch", "0x41");
    let goto = write.find("goto LAB_").expect("a goto");
    assert!(
        write[goto..].contains("\n--\n") && write[goto..].contains("return"),
        "{write}"
    );
    assert!(dec("letters", "b").contains("case 0x62:"));
    let args = ["-d", "switch", "dec", "dispatch", "--case", "9"];
    let out = gd(&args);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("no case 9 in dispatch's C: its switches' cases are OP_READ, OP_WRITE"),
        "{err}"
    );
    gd_ok(&["rm", "switch"]);
}

/// `fn gaps`, and `fn create` making functions of them, on the same code.
fn gaps() {
    // code no function holds: disassembled for one that is deleted again
    for at in ["0x100050", "0x100070"] {
        on("arm", &["fn", "create", at]);
        on("arm", &["fn", "rm", at]);
    }
    let gaps = || -> Vec<String> {
        rows(&on("arm", &["fn", "gaps"]))
            .iter()
            .map(|r| {
                let padding = if r["padding"] == true { " padding" } else { "" };
                format!("{} {}{padding}", r["address"].as_str().unwrap(), r["size"])
            })
            .collect()
    };
    // and what nothing was disassembled for (0x100078), but no data
    assert_eq!(
        gaps(),
        [
            "00100050 8 padding",
            "00100058 24",
            "00100070 4",
            "00100078 8"
        ]
    );
    let ids = on("arm", &["fn", "gaps", "-f", "NOT padding", "-o", "ids"]);
    assert_eq!(ids, "00100058\n00100070\n00100078\n");
    let args = ["-d", "arm", "fn", "create", "-"];
    let made = rows(&ok(&args, run(&ws(), &args, &[], Some(&ids))));
    assert!(
        made.len() == 3 && made[0]["created"] == "FUN_00100058",
        "{made:?}"
    );
    assert_eq!(gaps(), ["00100050 8 padding"]);
    let thunk = json_obj("fn get", &on("arm", &["fn", "get", "0x100070"]));
    assert_eq!(thunk["thunk"], "FUN_00100048", "{thunk}");
    // one undo point
    on("arm", &["undo"]);
    assert_eq!(gaps().len(), 4);
    // another function's entry in its body
    on("arm", &["fn", "create", "0x100058", "0x100078"]);
    let f = json_obj("fn get", &on("arm", &["fn", "get", "0x100058"]));
    assert!(
        f["end"] == "0010006f" && f["inside"] == serde_json::json!(["00100068"]),
        "{f}"
    );
    let (code, err) = gd_err(&["-d", "arm", "fn", "create", "0x100058", "0x100070"]);
    assert!(
        code == Some(1) && err.contains("already starts"),
        "{code:?} {err}"
    );
    gd_ok(&["rm", "arm", "--force"]);
}
