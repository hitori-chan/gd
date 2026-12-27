//! What reads a program: lists, addresses, disassembly, C.

use serde_json::Value as Json;

use crate::harness::*;

#[test]
fn read() {
    subject(
        "read",
        &["hello"],
        phases![queries, addresses, targets, decompile],
    );
}

fn queries() {
    let out = gd_ok(&["fn", "ls", "-f", "name=compute"]);
    let r = first_row(&out);
    assert!(
        r["name"] == "compute" && r.get("signature").is_none(),
        "fn ls (no prototype unless asked): {out}"
    );
    let signed = |args: &[&str]| {
        rows(&gd_ok(&[&["fn", "ls", "--limit", "0"][..], args].concat()))
            .iter()
            .filter(|r| r["signature"].is_string())
            .count()
    };
    assert!(
        signed(&[]) == 0 && signed(&["--fields", "name,signature"]) > 0,
        "--fields signature"
    );

    // Constants in hex, 0-9 as digits.
    let out = gd_ok(&["dec", "main"]);
    assert!(
        out.contains("main(") && out.contains("compute(0x15,0x15)") && out.contains("& 1;"),
        "dec constants:\n{out}"
    );
    // The same constant as an operand, given in decimal.
    let out = gd_ok(&["find", "const", "21"]);
    assert!(
        rows(&out).iter().any(|r| fname(r) == "main"
            && r["text"].as_str().is_some_and(|t| t.starts_with("MOV"))
            && r["text"].as_str().is_some_and(|t| t.contains("0x15"))),
        "find const operand:\n{out}"
    );
    // Instructions: regex or text with spaces ignored, any case.
    let insn = |args: &[&str]| rows(&gd_ok(&[&["find", "insn"][..], args].concat()));
    let plain = insn(&["mov edi,0x15"]);
    assert!(
        !plain.is_empty() && plain.iter().all(|r| fname(r) == "main"),
        "find insn: {plain:?}"
    );
    assert_eq!(
        insn(&["--regex", "^MOV +EDI, *0x15$"]).len(),
        plain.len(),
        "find insn --regex"
    );

    // Disassembly: asm text by default, on a pipe too; rows on request.
    let out = gd_ok(&["dis", "main", "-n", "12"]);
    assert!(
        out.starts_with("main:\n") && (out.contains("PUSH") || out.contains("CALL")),
        "dis:\n{out}"
    );
    let r = rows(&gd_ok(&[
        "dis",
        "main",
        "-n",
        "60",
        "-f",
        "mnemonic=CALL",
        "-o",
        "jsonl",
    ]));
    assert!(
        !r.is_empty() && r.iter().all(|r| r["mnemonic"] == "CALL"),
        "dis -f: {r:?}"
    );
    // -C: the instructions before the address, the address marked.
    let three = rows(&gd_ok(&["dis", "main", "-n", "3", "-o", "jsonl"]));
    let at = |i: usize| three[i]["address"].as_str().unwrap().to_string();
    let (first, third) = (at(0), at(2));
    // A..B is --end's: up to it, with it
    assert_eq!(
        gd_ok(&["dis", &format!("0x{first}..0x{third}")]),
        gd_ok(&["dis", &first, "--end", &third])
    );
    let out = gd_ok(&["dis", &third, "-C", "2", "-n", "1"]);
    let marked: Vec<&str> = out.lines().filter(|l| l.starts_with("> ")).collect();
    assert!(
        marked.len() == 1 && marked[0].contains(&third) && out.lines().count() == 4,
        "dis -C 2:\n{out}"
    );

    let out = gd_ok(&["str", "ls", "-f", "value~gd-e2e-marker"]);
    assert!(out.contains("gd-e2e-marker-string"), "strings:\n{out}");
    // Section names and .dynstr are file metadata: only with --all.
    let names = |all: bool| {
        let mut v = vec!["str", "ls", ".text", "--fields", "value"];
        if all {
            v.push("--all");
        }
        gd_ok(&v)
    };
    assert!(
        names(false).trim().is_empty(),
        "metadata strings by default"
    );
    assert!(names(true).contains("\".text\""), "str ls --all");

    // "gd-e2e": the marker string's first bytes.
    let hit = first_row(&gd_ok(&["find", "bytes", "67642d653265"]));
    assert!(hit["address"].is_string(), "find bytes: {hit}");
    let out = gd_ok(&["find", "bytes", "dead1234beef5678"]);
    assert!(out.trim().is_empty(), "a miss prints no rows: {out}");

    assert!(
        gd_ok(&["sym", "ls", "compute"]).contains("compute"),
        "sym ls"
    );
    assert!(gd_ok(&["mem", "map"]).contains(".text"), "mem map");
    let info = json_obj("info", &gd_ok(&["info"]));
    assert!(info["functions"].as_u64() > Some(3), "{info}");
    assert!(
        info["file"] == "hello" && info["sha256"].as_str().map(str::len) == Some(64),
        "{info}"
    );

    // Exports: the dynsym-defined set (the fixture exports main alone).
    let out = gd_ok(&[
        "sym", "ls", "-f", "export", "--fields", "name", "--limit", "0",
    ]);
    let names: Vec<String> = rows(&out)
        .iter()
        .filter_map(|r| r["name"].as_str().map(str::to_string))
        .collect();
    assert_eq!(names, ["main"], "exports: {out}");
    // Of a name in two versions, both.
    gd_ok(&["open", "versions.so"]);
    let get = rows(&on(
        "versions",
        &["sym", "ls", "-f", "export AND name ~ get"],
    ));
    assert_eq!(get.len(), 2, "{get:?}");
    assert!(on("versions", &["info", "--json"]).contains("\"exports\": 3"));
    // The file's own metadata counts when asked for, its notes never.
    let to = |args: &[&str]| rows(&gd_ok(&[&["xref", "to", "main"], args].concat()));
    let (few, more) = (to(&[]), to(&["--all"]));
    assert!(
        few.len() < more.len() && few.iter().all(|r| more.contains(r)),
        "{more:?}"
    );
    let stats = json_obj("info", &gd_ok(&["info", "--stats"]));
    let notes = gd_ok(&["cmt", "ls", "--count"]);
    assert_eq!(stats["comments"].to_string(), notes.trim(), "{stats}");
    // Imports carry their stub in memory, not EXTERNAL:nnnn.
    let out = gd_ok(&["sym", "ls", "-f", "import", "--limit", "0"]);
    assert!(
        out.contains("\"printf\"") && !out.contains("EXTERNAL:"),
        "imports: {out}"
    );
    // An import's name is its stub; decompiling it says what it is.
    let r = first_row(&gd_ok(&["addr", "printf"]));
    assert!(
        r["block"].as_str().is_some_and(|b| b.starts_with(".plt")),
        "addr printf is its PLT stub: {r}"
    );
    let (_, err) = gd_err(&["dec", "printf"]);
    assert!(err.contains("is an import"), "dec an import: {err}");
    // Calls the C leaves out are named, on the line that says it does.
    gd_ok(&["open", "unreached.o"]);
    let c = on("unreached", &["dec", "decided", "--grep", "lost|kept"]);
    assert!(
        c.contains("(ram,0x0010000c): lost @ 0010000c, a computed one @ 00100010 */")
            && c.contains("kept()"),
        "unreachable calls: {c}"
    );

    assert!(
        gd_ok(&["xref", "from", "main"]).contains("compute"),
        "xref from"
    );
    let out = gd_ok(&["xref", "to", "compute"]);
    assert!(
        rows(&out)
            .iter()
            .any(|r| r["loc"].as_str().is_some_and(|l| l.starts_with("main+0x"))),
        "xref to compute: loc main+0x…:\n{out}"
    );
    // Every row is a reference from code or data (no "Entry Point"), its
    // `function` left out as `loc` names it: filters still see it.
    let r = rows(&out);
    assert!(
        r.iter()
            .all(|r| r["from"].as_str().is_some_and(|f| hex(f) > 0) && r.get("function").is_none()),
        "xref to rows: {out}"
    );
    let r = rows(&gd_ok(&[
        "xref",
        "to",
        "compute",
        "-f",
        "function = main",
        "--fields",
        "from,function",
    ]));
    assert!(
        !r.is_empty() && r.iter().all(|r| r["function"] == "main"),
        "-f function, --fields function: {r:?}"
    );
    // Nothing refers to where the program has nothing: no answer.
    for how in ["to", "from"] {
        let (code, err) = gd_err(&["xref", how, "0xdead0000"]);
        assert!(
            code == Some(2) && err.contains("dead0000 is not in memory"),
            "xref {how}: {err}"
        );
    }
    // A name is exact: part of one fails, the tip naming the function.
    let (code, err) = gd_err(&["fn", "get", "comput"]);
    assert!(
        code == Some(1)
            && err.contains("error: ")
            && err.contains("tip: ")
            && err.contains("compute"),
        "part of a name: {err}"
    );
    // An address as gd prints it, bare hex, is an address.
    let at = first_row(&gd_ok(&["fn", "get", "compute"]))["address"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(first_row(&gd_ok(&["fn", "get", &at]))["name"], "compute");
    gd_ok(&["fn", "gaps"]);

    // PATTERN: text, `*` in a name, or a regular expression.
    let names = |args: &[&str]| gd_ok(&[args, &["--sort", "name", "-o", "ids"]].concat());
    let named = |f: &str| gd_ok(&["fn", "ls", "-f", f, "--sort", "name", "-o", "ids"]);
    assert_eq!(
        names(&["fn", "ls", "'^(main|compute)$'"]),
        "",
        "quotes are text"
    );
    let two = names(&["fn", "ls", "^(main|compute)$"]);
    assert_eq!(two.lines().count(), 2, "a regular expression: {two}");
    assert_eq!(two, named("name in (main, compute)"));
    assert_eq!(names(&["fn", "ls", "c*pute"]), named("name = compute"));
    // Two -f: both.
    let both = gd_ok(&["fn", "ls", "-f", "name ~ m", "-f", "name = main", "--count"]);
    assert_eq!(both.trim(), "1", "-f twice ANDs");
    // A page of a search the bridge pages by its limit alone.
    let search = |args: &[&str]| {
        rows(&gd_ok(&[&["find", "str", "a"], args].concat()))
            .iter()
            .map(|r| r["address"].to_string())
            .collect::<Vec<_>>()
    };
    let all = search(&[]);
    assert!(all.len() > 4, "find str a: {all:?}");
    assert_eq!(search(&["--limit", "2"]), all[..2]);
    // A pipe gets every row; `limit`, set, cuts, and the note says so.
    let out = gd_in(&ws(), &["fn", "ls"], &[("GD_LIMIT", "2")]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(rows(&ok(&["fn", "ls"], out)).len(), 2);
    assert!(
        err.contains("[gd] 2 rows: --limit 0 for all"),
        "a cut list's note: {err}"
    );
    // A sort by a field no row has says so, and keeps the order.
    let out = gd(&["fn", "ls", "--sort", "-sise"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        rows(&ok(&["fn", "ls"], out)).len() > 2
            && err.contains("--sort: no row has sise (fields here: "),
        "{err}"
    );
    // A field no row has is named.
    let out = gd(&["fn", "ls", "-f", "nmae ~ main"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.stdout.is_empty() && err.contains("-f: no row has nmae (fields here: "),
        "a typo in -f: {err}"
    );
}

fn addresses() {
    let r = first_row(&gd_ok(&["addr", "main"]));
    assert!(
        r["loc"] == "main"
            && fname(&r) == "main"
            && r["block"].is_string()
            && r["file_offset"].is_string()
            && r["kind"] == "function"
            && r["source"] == "IMPORTED",
        "addr main: {r}"
    );
    // `loc` output is accepted back as an address.
    let r = first_row(&gd_ok(&["addr", "main+0x4"]));
    assert!(
        r["loc"] == "main+0x4" && r["function_offset"] == "0x4" && r["code"].is_string(),
        "addr main+0x4: {r}"
    );
    let out = gd_ok(&["addr", "main+1", "--fields", "loc", "-o", "ids"]);
    assert_eq!(out.trim(), "main+0x1", "addr --fields loc -o ids");
    // Several addresses; a bad one is an error row, not a failure.
    let r = rows(&gd_ok(&["addr", "main", "compute", "no_such_symbol_xyz"]));
    assert!(
        r.len() == 3 && r[2]["error"].is_string(),
        "one row per address: {r:?}"
    );
    // A name that isn't there says what is close, whatever asks for it.
    for args in [&["addr", "mian"][..], &["dis", "mian"], &["dec", "mian"]] {
        let (code, err) = gd_err(args);
        assert!(
            code == Some(1) && err.contains("tip: did you mean main"),
            "{args:?}: {err}"
        );
    }
    let r = rows(&gd_ok(&["addr", "main", "mian"]));
    let hint = r[1]["hint"].as_str();
    assert!(
        hint.is_some_and(|h| h.starts_with("did you mean main")),
        "{r:?}"
    );
    // One outside memory that nothing refers to is no answer.
    let (code, err) = gd_err(&["addr", "0x7eee0000"]);
    assert!(
        code == Some(2) && err.contains("7eee0000 is not in memory"),
        "{err}"
    );

    let out = gd_ok(&["mem", "read", "main", "--as", "u8", "-n", "4"]);
    assert!(
        rows(&out).len() == 4
            && first_row(&out)["value"]
                .as_str()
                .is_some_and(|v| v.starts_with("0x")),
        "4 decoded values:\n{out}"
    );
    let out = gd_ok(&["mem", "read", "main", "16", "-o", "table"]);
    assert!(
        out.contains('|') && out.lines().count() == 1,
        "hexdump:\n{out}"
    );

    // A write outside memory, or over a block's end, writes nothing.
    let end = rows(&gd_ok(&["mem", "map"]))
        .into_iter()
        .find(|b| b["name"] == ".text")
        .expect(".text")["end"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, err) = gd_err(&["patch", "bytes", &end, "90 90 90 90"]);
    assert!(
        err.contains("4 bytes at") && err.contains("run past the end of .text"),
        "a patch past the end: {err}"
    );
    for args in [
        &["patch", "bytes", "0x10", "90"][..],
        &["type", "apply", "0x10", "int"],
        &["cmt", "set", "0x10", "x"],
    ] {
        let (code, err) = gd_err(args);
        assert!(
            code == Some(2) && err.contains("00000010 is not in memory"),
            "gd {args:?}: {err}"
        );
    }

    // Address filters compare numerically.
    let count = |args: &[&str]| -> u64 {
        gd_ok(&[args, &["--count"]].concat())
            .trim()
            .parse()
            .unwrap()
    };
    let all = count(&["fn", "ls"]);
    assert_eq!(count(&["fn", "ls", "-f", "address >= 0x0"]), all);
    assert_eq!(count(&["fn", "ls", "-f", "address < 0x0"]), 0);
    assert!(count(&["fn", "ls", "-f", "name!~a"]) < all, "name!~a");

    let out = gd_ok(&["mem", "data", "--limit", "0"]);
    assert!(
        rows(&out).iter().any(|r| r.get("value").is_some()),
        "defined data carries values:\n{out}"
    );
}

/// What a target may be written as (targets.cpp).
fn targets() {
    gd_ok(&["open", "targets.so"]);
    let ask = |args: &[&str]| gd(&[&["-d", "targets"][..], args].concat());
    let said = |args: &[&str]| String::from_utf8_lossy(&ask(args).stderr).to_string();
    let at = |t: &str| {
        let out = on("targets", &["fn", "get", t, "-o", "json"]);
        json_obj("fn get", &out)["address"]
            .as_str()
            .unwrap()
            .to_string()
    };

    // One of several functions, by its parameters.
    let grow = "geo::Rect::grow";
    let (one, two) = (at("geo::Rect::grow(int)"), at("geo::Rect::grow( int,int )"));
    assert!(one < two && two < at("geo::Rect::grow(geo::Rect const&) const"));
    assert_eq!(at("grow(char*)"), at("_Z4growPc"));
    let err = said(&["dec", "geo::Rect::grow(char)"]);
    assert!(
        err.contains("did you mean geo::Rect::grow(int), geo::Rect::grow(int,int)"),
        "{err}"
    );
    // The name alone: a read says which it took, a write takes none.
    for args in [
        &["dec", grow][..],
        &["dis", grow],
        &["xref", "to", grow],
        &["find", "calls", grow],
        &["cg", "callers", grow],
    ] {
        let err = said(args);
        assert!(
            err.contains("3 have the name geo::Rect::grow: this is geo::Rect::grow(int) at"),
            "gd {args:?}: {err}"
        );
    }
    for args in [
        &["sym", "rename", grow, "x"][..],
        &["cmt", "set", grow, "x"],
        &["fn", "rm", grow],
    ] {
        let err = said(args);
        assert!(
            !ask(args).status.success()
                && err.contains("geo::Rect::grow(int,int)")
                && err.contains("use one with its parameters, or an address"),
            "gd {args:?}: {err}"
        );
    }

    // As objdump, or IDA, has the address.
    let own = format!("{:x}", hex(&one) - 0x10_0000);
    for t in [
        format!("0x{own}"),
        format!("sub_{}", own.to_uppercase()),
        format!("loc_{one}"),
    ] {
        assert_eq!(at(&t), one, "{t}");
    }
    let err = said(&["dis", &format!("0x{own}"), "-n", "1"]);
    assert!(
        err.contains(&format!("is not in memory: taken for {one}")),
        "{err}"
    );
    let err = said(&["cmt", "set", &format!("0x{own}"), "x"]);
    assert!(
        err.contains("is not in memory") && err.contains(&format!("did you mean {one}?")),
        "a write takes it whole: {err}"
    );

    // A string by its text.
    let user = |t: &str| {
        let r = rows(&on("targets", &["xref", "to", t]));
        r.iter().map(|r| fname(r).to_string()).collect::<Vec<_>>()
    };
    assert_eq!(user("\"grow\""), ["geo::Rect::area"], "not `grow by …`");
    assert_eq!(user("\"GROW\""), [grow]);
    assert_eq!(user("\"both sides\""), [grow], "the only one that has it");
    let err = said(&["xref", "to", "\"grow by\""]);
    assert!(
        err.contains("2 strings have \"grow by\"") && err.contains("\"grow by both sides\""),
        "{err}"
    );
}

fn decompile() {
    let r = first_row(&gd_ok(&["find", "str", "gd-e2e-marker", "--refs"]));
    assert!(
        r["refs"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["function"] == "msg")),
        "find str --refs names msg: {r}"
    );
    let c_file = base().join("main.c");
    let out = gd_ok(&["dec", "main", "--out", c_file.to_str().unwrap()]);
    assert!(
        msg("dec --out", &out).contains("(1 function, "),
        "dec --out: {out}"
    );
    assert!(std::fs::read_to_string(&c_file).unwrap().contains("main("));
    // FUNC `-`: the functions a list printed, from stdin.
    let dir = base().join("c");
    let list = gd_ok(&["fn", "ls", "-f", "name IN [main, compute]", "-o", "ids"]);
    let out = ok(
        &["dec", "-"],
        run(
            &ws(),
            &["dec", "-", "--out", &format!("{}/", dir.display())],
            &[],
            Some(&list),
        ),
    );
    assert!(
        msg("dec - --out DIR/", &out).contains("(2 functions, "),
        "{out}"
    );
    assert!(dir.join("main.c").is_file() && dir.join("compute.c").is_file());
    // Its folder is made; a function that fails is named, and the rest are
    // written; when all fail, the file stays as it was.
    let nested = base().join("made/for/it.c");
    let nested = nested.to_str().unwrap();
    let args = ["dec", "main", "no_such_fn", "--out", nested];
    let out = gd(&args);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[gd] no function named 'no_such_fn'")
            && msg("dec --out", &ok(&args, out)).contains("(1 function, "),
        "one of two"
    );
    gd_err(&["dec", "no_such_fn", "--out", nested]);
    assert!(std::fs::read_to_string(nested).unwrap().contains("main("));
    let out = gd_ok(&["fn", "mem", "compute", "-o", "json"]);
    assert!(
        serde_json::from_str::<Json>(&out).is_ok_and(|v| v.is_array()),
        "fn mem is a row list: {out}"
    );

    // Windows on the C: numbered lines; --at marks the line of an address.
    let out = gd_ok(&["dec", "main", "--grep", "compute", "-C", "1"]);
    let hit = out.lines().find(|l| l.contains("compute(0x15"));
    assert!(
        out.starts_with("// main @ ")
            && hit.is_some_and(|l| l.trim_start().starts_with(char::is_numeric))
            && out.lines().count() == 4,
        "dec --grep -C 1:\n{out}"
    );
    let call = rows(&gd_ok(&["xref", "to", "msg"]))
        .into_iter()
        .find(|r| fname(r) == "main")
        .and_then(|r| r["from"].as_str().map(str::to_string))
        .expect("main calls msg");
    let out = gd_ok(&["dec", "--at", &call, "-C", "0"]);
    let marked: Vec<&str> = out.lines().filter(|l| l.starts_with('>')).collect();
    assert!(
        marked.len() == 1 && marked[0].contains("msg()"),
        "dec --at {call}:\n{out}"
    );
    let out = gd_ok(&["dec", "main", "--lines", "1:3"]);
    assert_eq!(out.lines().count(), 4, "dec --lines 1:3:\n{out}");
    let out = gd_ok(&["dec", "compute", "--addr"]);
    let addressed = out.lines().filter(|l| {
        l.split_whitespace()
            .next()
            .is_some_and(|w| w.len() == 8 && u64::from_str_radix(w, 16).is_ok())
    });
    assert!(addressed.count() >= 2, "dec --addr:\n{out}");
    // The locals: lvar ls; --no-locals drops their declarations.
    let vars = rows(&gd_ok(&["lvar", "ls", "compute"]));
    let local = vars
        .iter()
        .find(|v| v["kind"] == "local")
        .map(|v| {
            format!(
                "{} {};",
                v["type"].as_str().unwrap(),
                v["name"].as_str().unwrap()
            )
        })
        .expect("compute has a local");
    assert!(
        vars.iter().filter(|v| v["kind"] == "arg").count() == 2,
        "lvar ls: {vars:?}"
    );
    let decl = |out: &str| out.lines().any(|l| l.trim() == local);
    let (all, short) = (
        gd_ok(&["dec", "compute", "--raw"]),
        gd_ok(&["dec", "compute"]),
    );
    assert!(decl(&all), "the local's declaration:\n{all}");
    let declared = |c: &str| {
        let body = c.lines().skip_while(|l| *l != "{").skip(1);
        body.take_while(|l| !l.trim().is_empty()).count()
    };
    let types: std::collections::HashSet<_> = vars
        .iter()
        .filter(|v| v["kind"] == "local")
        .map(|v| v["type"].as_str().unwrap().trim_end_matches([' ', '*']))
        .collect();
    assert!(
        declared(&short) <= types.len() && declared(&short) <= declared(&all),
        "a line per type:\n{short}"
    );
    assert!(
        !decl(&gd_ok(&["dec", "compute", "--no-locals"])),
        "--no-locals"
    );
}
