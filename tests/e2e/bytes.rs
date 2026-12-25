//! Bytes with no format of their own: structures, tables, text.

use crate::harness::*;

#[test]
fn bytes() {
    subject(
        "bytes",
        &[],
        phases![raw_bytes, members, layouts, raw_search],
    );
}

/// Raw bytes no loader knows: loaded with a language at an address, and
/// again the same way by --fresh.
fn raw_bytes() {
    #[rustfmt::skip]
    let image: &[u8] = &[
        // 0x00: push rbp; mov rbp,rsp; mov [rbp-8],rdi; mov eax,7; pop rbp; ret
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0xb8, 7, 0, 0, 0, 0x5d, 0xc3, 0x90,
        // 0x10: mov eax,[rdi+8]; inc eax; mov [rdi+8],eax; ret
        0x8b, 0x47, 8, 0xff, 0xc0, 0x89, 0x47, 8, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        // 0x20: add rdi,8; call 0x00; ret
        0x48, 0x83, 0xc7, 8, 0xe8, 0xd7, 0xff, 0xff, 0xff, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        // 0x30: a structure of data
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // 0x40: mov eax,[rip-0xe] (0x38); ret
        0x8b, 0x05, 0xf2, 0xff, 0xff, 0xff, 0xc3, 0x90,
    ];
    std::fs::write(ws().join("fw.bin"), image).unwrap();
    let (code, err) = gd_err(&["open", "fw.bin"]);
    assert_eq!(code, Some(2), "{err}");
    assert!(
        err.contains("can't load fw.bin") && err.contains("--language ID --base ADDR"),
        "no format: {err}"
    );
    let open = |lang: &str, base: &str| {
        let (code, err) = gd_err(&["open", "fw.bin", "--language", lang, "--base", base]);
        assert_eq!(code, Some(2), "{lang} {base}: {err}");
        err
    };
    assert!(open("arm:le:32:v8", "zz").contains("zz is not an address in ARM:LE:32:v8"));
    assert!(open("ARM:LE:32:v8", "0x100000000").contains("0x100000000 is not an address"));
    assert!(open("x86:LE:64", "0").contains("x86:LE:64:default"));
    assert!(open("x86:LE:64:default:gc", "0").contains("compilers: "));

    let gcc = "x86:LE:64:default:gcc";
    let args = ["open", "fw.bin", "--language", gcc, "--base", "0x8000000"];
    let d = json_obj("open --base", &gd_ok(&args));
    assert_eq!(d["language"], "x86:LE:64:default", "{d}");
    let (code, err) = gd_err(&args);
    assert!(
        code == Some(2) && err.contains("fw is imported already"),
        "{err}"
    );
    let whole = || {
        let map = rows(&on("fw", &["mem", "map"]));
        assert!(
            map.len() == 1 && map[0]["start"] == "08000000" && map[0]["size"] == image.len(),
            "{map:?}"
        );
        assert_eq!(json_obj("info", &on("fw", &["info"]))["compiler"], "gcc");
    };
    whole();
    gd(&["-d", "fw", "fn", "create", "0x8000000"]); // unless the analysis made it
    let c = on("fw", &["dec", "0x8000000", "-o", "c"]);
    assert!(c.contains("return 7;"), "{c}");
    gd_ok(&["open", "fw", "--fresh", "--no-analyze"]);
    whole();
    // With no function to record, gd still knows nothing was set in it.
    let none = on("fw", &["export"]);
    assert!(none.lines().all(|l| l.starts_with('#')), "{none}");
}

/// `xref to STRUCT.member`, on raw_bytes' program: what the C reads,
/// writes and takes, through a pointer and in a global.
fn members() {
    let fw = |args: &[&str]| on("fw", args);
    fw(&[
        "type",
        "create",
        "struct e2e_conn { int fd; int pad; int state; int left; };",
    ]);
    for (at, proto) in [
        ("0x8000000", "int e2e_take(int *p)"),
        ("0x8000010", "void e2e_bump(e2e_conn *c)"),
        ("0x8000020", "int e2e_pass(e2e_conn *c)"),
        ("0x8000040", "int e2e_get(void)"),
    ] {
        // the analysis may have made it
        gd(&["-d", "fw", "fn", "create", at]);
        fw(&["type", "apply", at, proto]);
    }
    fw(&["type", "apply", "0x8000030", "e2e_conn"]);
    let r = rows(&fw(&["xref", "to", "e2e_conn.state"]));
    let got: Vec<_> = r
        .iter()
        .map(|x| {
            format!(
                "{} {}",
                x["from"].as_str().unwrap(),
                x["kind"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "08000010 read",
            "08000015 write",
            "08000024 data",
            "08000040 read"
        ],
        "{r:?}"
    );
    let text = r[1]["text"].as_str().unwrap();
    assert!(
        text.starts_with("c->state = ") && r[1]["line"].is_u64(),
        "{r:?}"
    );
    let keys: Vec<_> = r[0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["from", "loc", "kind", "line", "text"]);
    let out = gd(&["-d", "fw", "xref", "to", "e2e_conn.left"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && err.contains("no C names e2e_conn.left"),
        "{err}"
    );
    let (code, err) = gd_err(&["-d", "fw", "xref", "to", "e2e_conn.stat"]);
    assert!(
        code == Some(1) && err.contains("did you mean: state?"),
        "{err}"
    );
    gd_ok(&["rm", "fw", "--force"]);
}

/// `mem read --as TYPE` on a raw image of data: a structure field by
/// field, a table one row per record, and nothing written.
fn layouts() {
    let mut image = vec![0u8; 0x100];
    let mut put = |at: usize, b: &[u8]| image[at..at + b.len()].copy_from_slice(b);
    // two records { u32 n; u32 kind; char name[8]; char *text; void *fn; }
    put(0x00, &[3, 0, 0, 0, 5, 0, 0, 0]);
    put(0x08, b"read");
    put(0x10, &0x800_0060u64.to_le_bytes());
    put(0x18, &0x800_0070u64.to_le_bytes());
    put(0x20, &[0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0]);
    put(0x28, b"writeall");
    // { f32 a; f32 nan; i16 s; u8 lo:3, hi:5; char c; u32 at[2][2]; }
    put(0x40, &1.5f32.to_le_bytes());
    put(0x44, &f32::NAN.to_le_bytes());
    put(
        0x48,
        &[
            0xfe, 0xff, 0x4d, b'c', 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4,
        ],
    );
    put(0x60, b"hello text");
    let wide = |s: &str, unit: usize| -> Vec<u8> {
        s.bytes()
            .flat_map(|b| [&[b][..], &vec![0; unit - 1]].concat())
            .collect()
    };
    put(0x80, &wide("Wide Text", 2));
    put(0xa0, &wide("Wider", 4));
    put(0xc0, "café noir".as_bytes());
    std::fs::write(ws().join("data.bin"), &image).unwrap();
    let import = |name: &str, lang: &str| {
        let raw = ["--language", lang, "--base", "0x8000000", "--no-analyze"];
        gd_ok(&[&["open", "data.bin", "--name", name][..], &raw].concat());
    };
    import("data", "x86:LE:64:default:gcc");
    let data = |args: &[&str]| on("data", args);
    let read = |args: &[&str]| rows(&data(&[&["mem", "read"][..], args].concat()));
    let op = "struct { u32 n; u32 kind; char name[8]; char *text; void *fn; }";
    let types = data(&["type", "ls", "--all"]);

    let r = read(&["0x8000000", "--as", op]);
    assert_eq!(
        r,
        rows(
            r#"{"address":"08000000","offset":"0x0","field":"n","type":"u32","value":"0x3","dec":"3"}
{"address":"08000004","offset":"0x4","field":"kind","type":"u32","value":"0x5","dec":"5"}
{"address":"08000008","offset":"0x8","field":"name","type":"char[8]","value":"read"}
{"address":"08000010","offset":"0x10","field":"text","type":"char *","value":"08000060","target":"ram+0x60","text":"hello text"}
{"address":"08000018","offset":"0x18","field":"fn","type":"void *","value":"08000070","target":"ram+0x70"}"#
        ),
    );
    // A table: text, what a pointer points at, or the value; a null
    // pointer says nothing.
    let table = rows(
        r#"{"index":0,"address":"08000000","n":"0x3","kind":"0x5","name":"read","text":"hello text","fn":"ram+0x70"}
{"index":1,"address":"08000020","n":"0xffffffff","kind":"0x2","name":"writeall"}"#,
    );
    assert_eq!(read(&["0x8000000", "--as", op, "-n", "2"]), table);
    assert_eq!(read(&["0x8000000", "--as", &format!("{op}[2]")]), table);
    assert_eq!(read(&["0x8000000", "0x40", "--as", op]), table);
    let kept = read(&["0x8000000", "--as", op, "-n", "2", "-f", "name ~ write"]);
    assert_eq!(kept.len(), 1, "{kept:?}");
    // Bitfields, floats, arrays.
    let r = read(&[
        "0x8000040",
        "--as",
        "struct { f32 a; f32 nan; i16 s; u8 lo:3; u8 hi:5; char c; struct { u32 at[2][2]; } in; }",
    ]);
    let got: Vec<String> = r
        .iter()
        .map(|x| format!("{}={}", x["field"].as_str().unwrap(), x["value"]))
        .collect();
    assert_eq!(
        got.join(" "),
        r#"a=1.5 nan="NaN" s=-2 lo="0x5" hi="0x9" c="0x63" in.at[0]=["0x1","0x2"] in.at[1]=["0x3","0x4"]"#
    );
    assert_eq!(r[5]["text"], "c", "{r:?}");
    assert_eq!(
        first_row(&data(&["mem", "read", "0x8000060", "--as", "char[16]"]))["value"],
        "hello text"
    );
    assert_eq!(read(&["0x8000000", "--as", "u32[4]"]).len(), 4);
    let r = read(&["0x8000010", "--as", "ptr[2][1]"]);
    assert!(
        r.len() == 2 && r[1]["address"] == "08000018" && r[1].to_string().contains("ram+0x70"),
        "{r:?}"
    );
    assert_eq!(read(&["0x8000000", "--as", "unsigned int"])[0]["dec"], "3");

    // What isn't a type, or says two counts.
    for (args, code, says) in [
        (
            &["0x8000000", "--as", "struct { nosuch_t x; }"][..],
            1,
            "type not found: nosuch_t",
        ),
        (&["0x8000000", "--as", "struct { u32 }"], 2, "not C"),
        (
            &["0x8000000", "--as", "nosuch_t"],
            1,
            "type not found: nosuch_t",
        ),
        (
            &["0x8000000", "--as", "struct { struct nosuch s; }"],
            1,
            "nosuch",
        ),
        (&["0x8000000", "--as", "u32[4]", "-n", "2"], 2, "drop -n"),
        (
            &["0x8000000", "8", "--as", "u32", "-n", "2"],
            2,
            "cannot be used with",
        ),
    ] {
        let (got, err) = gd_err(&[&["-d", "data", "mem", "read"][..], args].concat());
        assert!(
            got == Some(code) && err.contains(says),
            "{args:?}: {got:?} {err}"
        );
    }
    // The file's bytes, wherever the program's were changed; an offset in
    // the file.
    let map = first_row(&data(&["mem", "map"]));
    assert_eq!(map["file_offset"], "0x0", "{map}");
    data(&["patch", "bytes", "0x8000000", "09"]);
    let n = |args: &[&str]| read(&[args, &["--as", "u32"]].concat())[0]["dec"].clone();
    assert_eq!(n(&["0x8000000"]), "9");
    assert_eq!(n(&["0x8000000", "--file-bytes"]), "3");
    assert_eq!(n(&["0x20", "--file-offset"]), "4294967295");
    let dump = data(&[
        "mem",
        "read",
        "0",
        "4",
        "--file-offset",
        "--file-bytes",
        "-o",
        "compact",
    ]);
    assert!(dump.starts_with("08000000  03 00 00 00"), "{dump}");
    let (code, err) = gd_err(&["-d", "data", "mem", "read", "0x100", "--file-offset"]);
    assert!(
        code == Some(1) && err.contains("file offset 0x100 is loaded nowhere"),
        "{err}"
    );
    data(&["undo"]);
    // Nothing of a layout stays: no type, no write.
    assert_eq!(
        data(&["type", "ls", "--all"]),
        types,
        "types after the reads"
    );
    assert!(rows(&data(&["undo", "--list"])).is_empty(), "no write");

    // The program's own types, a structure in one, an enum's members.
    data(&[
        "type",
        "create",
        "enum e2e_kind { K_BIT = 1, K_WRITE = 2, K_FOUR = 4 };",
    ]);
    data(&[
        "type",
        "create",
        "struct e2e_op { uint n; e2e_kind kind; char name[8]; };",
    ]);
    let writes = rows(&data(&["undo", "--list"])).len();
    let r = read(&["0x8000000", "--as", "e2e_op"]);
    assert!(
        r.len() == 3 && r[1]["value"] == "0x5" && r[1]["text"] == "K_BIT | K_FOUR",
        "{r:?}"
    );
    let r = read(&[
        "0x8000000",
        "--as",
        "struct { struct e2e_op op; char *text; void *fn; }[2]",
    ]);
    assert!(
        r.len() == 2
            && r[1]["op.kind"] == "K_WRITE"
            && r[0]["op.name"] == "read"
            && r[0]["text"] == "hello text",
        "{r:?}"
    );
    assert_eq!(
        read(&["0x8000004", "--as", "e2e_kind"])[0]["text"],
        "K_BIT | K_FOUR"
    );
    assert_eq!(rows(&data(&["undo", "--list"])).len(), writes, "no write");

    // In the program's byte order.
    import("big", "MIPS:BE:32:default");
    let r = rows(&on(
        "big",
        &[
            "mem",
            "read",
            "0x8000000",
            "--as",
            "struct { u16 a; u16 b; u32 c; }",
        ],
    ));
    assert!(
        r[0]["value"] == "0x300" && r[2]["value"] == "0x5000000",
        "{r:?}"
    );
    gd_ok(&["rm", "big"]);
}

/// `find bytes` and `find str` on layouts' program, where nothing is
/// defined.
fn raw_search() {
    let find = |args: &[&str]| rows(&on("data", &[&["find"][..], args].concat()));
    let r = find(&["bytes", "68 6? ?c 6C ??"]);
    assert!(
        r.len() == 1 && r[0]["address"] == "08000060" && r[0]["bytes"] == "68656c6c6f",
        "nibbles: {r:?}"
    );
    let (code, err) = gd_err(&["-d", "data", "find", "bytes", "48 8"]);
    assert!(
        code == Some(2) && err.contains("8 is not whole bytes"),
        "{err}"
    );
    let text = |t: &str| {
        find(&["str", t])
            .iter()
            .map(|r| {
                let enc = r["encoding"].as_str().unwrap_or("8-bit");
                assert_eq!(r["undefined"], true, "{r}");
                format!(
                    "{} {} {enc} {}",
                    r["address"].as_str().unwrap(),
                    r["value"],
                    r["size"]
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        text("TEXT"),
        [
            r#"08000060 "hello text" 8-bit 10"#,
            r#"08000080 "Wide Text" utf-16 18"#
        ]
    );
    assert_eq!(
        text("wide"),
        [
            r#"08000080 "Wide Text" utf-16 18"#,
            r#"080000a0 "Wider" utf-32 20"#
        ]
    );
    assert_eq!(text("CAFÉ"), [r#"080000c0 "café noir" 8-bit 10"#]);
    gd_ok(&["rm", "data", "--force"]);
}
