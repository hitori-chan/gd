//! A part of a file: a fat Mach-O's slice, a kernelcache's kext, a dyld
//! shared cache's image.

use serde_json::Value as Json;

use crate::harness::*;

#[test]
fn images() {
    subject(
        "images",
        &[],
        phases![
            fat,
            kernel_addresses,
            kext,
            sym_copy,
            sym_copy_client,
            diff_images,
            shared_cache,
            shared_names
        ],
    );
}

/// `open --arch`: a universal Mach-O's slices, a program each.
fn fat() {
    // Asked for none: the first, and a note names the others.
    let out = gd(&["open", "fat.o"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let d = json_obj("open fat.o", &ok(&["open", "fat.o"], out));
    assert!(
        d["program"] == "fat" && d["language"].as_str().unwrap().starts_with("x86:LE:64"),
        "the first slice: {d}"
    );
    assert!(
        err.contains(
            "fat.o is a fat Mach-O of x86_64, arm64e: opening x86_64, the first; \
             `gd open fat.o --arch arm64e` opens arm64e (alias fat_arm64e)"
        ),
        "{err}"
    );
    let (code, err) = gd_err(&["open", "fat.o", "--arch", "arm64"]);
    assert!(
        code == Some(2)
            && err.contains("error: fat.o has no arm64 slice")
            && err.contains("tip: it holds x86_64, arm64e"),
        "{err}"
    );
    // One by its architecture, in any case; its file by the alias of it.
    let out = gd(&["open", "fat", "--arch", "ARM64E"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    ok(&["open --arch"], out);
    assert!(
        err.contains("[gd] fat_arm64e = fat.o (arm64e) in .gd.toml")
            && !err.contains("is a fat Mach-O"),
        "{err}"
    );
    assert!(on("fat_arm64e", &["sym", "ls"]).contains("_on_arm64e"));
    assert!(on("fat", &["sym", "ls"]).contains("_on_x86_64"));
    let r = rows(&gd_ok(&["ls", "-f", "arch = arm64e"]));
    assert!(
        r.len() == 1 && r[0]["name"] == "fat_arm64e" && r[0]["file"] == "fat.o",
        "ls: {r:?}"
    );
    // Its scratch copy is gone, so the program says where it came from; it
    // is made again for --fresh, and an open of the slice opens it.
    let dir = base().join("script-cwd");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("E2ePath.java"),
        "public class E2ePath extends ghidra.app.script.GhidraScript {\n\
           @Override public void run() { println(currentProgram.getExecutablePath()); }\n\
         }\n",
    )
    .unwrap();
    let db = in_project("fat_arm64e");
    let args = ["-d", &db, "script", "run", "E2ePath.java"];
    let path = ws().join("fat.o");
    assert_eq!(
        ok(&args, gd_in(&dir, &args, &[])).trim(),
        path.to_str().unwrap()
    );
    let d = json_obj("fresh", &gd_ok(&["open", "fat_arm64e", "--fresh"]));
    assert_eq!(d["analyzed"], true, "--fresh: {d}");
    let d = json_obj("again", &gd_ok(&["open", "fat.o", "--arch", "arm64e"]));
    assert!(d.get("analyzed").is_none(), "opened, not imported: {d}");

    // A thin file is opened as it is, if it is of that architecture.
    let (_, err) = gd_err(&["open", "iokit.o", "--arch", "arm64"]);
    assert!(
        err.contains("iokit.o has no arm64 slice: it is a thin arm64e Mach-O"),
        "{err}"
    );
    let d = json_obj("thin", &gd_ok(&["open", "iokit.o", "--arch", "arm64e"]));
    assert_eq!(d["program"], "iokit", "a thin file: {d}");
    let (_, err) = gd_err(&["open", "hello", "--arch", "arm64"]);
    assert!(err.contains("--arch arm64: hello is not a Mach-O"), "{err}");
}

fn kernel_addresses() {
    // An address quoted short (07004000 for fffffe0007004000): enough to
    // read, not to write.
    gd_ok(&["open", "high"]);
    for cmd in [
        &["mem", "read", "0x7004000"][..],
        &["dis", "0x7004000", "-n", "1"],
        &["addr", "sub_7004000"],
    ] {
        let o = gd(&[&["-d", "high"][..], cmd].concat());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            o.status.success()
                && err.contains("07004000 is not in memory: taken for fffffe0007004000"),
            "gd {cmd:?}: {err}"
        );
    }
    // a range as gd prints addresses
    let dis = |args: &[&str]| gd_ok(&[&["-d", "high", "dis"], args].concat());
    let whole = dis(&["fffffe0007004000..fffffe0007004008"]);
    assert_eq!(
        whole,
        dis(&["fffffe0007004000", "--end", "fffffe0007004008"])
    );
    let (_, err) = gd_err(&["-d", "high", "cmt", "set", "0x7004000", "x"]);
    assert!(
        err.contains("error: 07004000 is not in memory")
            && err.contains("tip: did you mean fffffe0007004000?"),
        "{err}"
    );
    let (_, err) = gd_err(&["-d", "iokit", "mem", "read", "0x7004000"]);
    assert!(
        err.contains("tip: `gd mem map` lists the memory blocks"),
        "nothing to suggest: {err}"
    );
}

/// `open --kext`: images of a kernelcache, a program each.
fn kext() {
    // By the last part of its bundle id, in any case.
    let out = gd(&["open", "kc_new", "--kext", "ONE"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let d = json_obj("open --kext", &ok(&["open", "--kext"], out));
    assert!(
        d["program"] == "one" && d["functions"].as_u64() > Some(11),
        "{d}"
    );
    assert!(
        err.contains("[gd] one = kc_new (com.test.one) in .gd.toml"),
        "{err}"
    );
    let r = rows(&gd_ok(&["ls", "-f", "kext EXISTS"]));
    assert!(
        r.len() == 1 && r[0]["kext"] == "com.test.one" && r[0]["file"] == "kc_new",
        "ls: {r:?}"
    );
    // Again, by its whole id: the same program.
    let d = json_obj(
        "again",
        &gd_ok(&["open", "kc_new", "--kext", "com.test.one"]),
    );
    assert!(
        d["program"] == "one" && d.get("analyzed").is_none(),
        "opened, not imported: {d}"
    );

    // Its symbols, the functions its stubs stand for, and its vtable: the
    // cache's chained pointers are the addresses they point to.
    let names: Vec<String> = rows(&on("one", &["fn", "ls"]))
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect();
    for f in ["_IOLog", "_panic", "_switched", "Foo::bar", "Foo::added"] {
        assert!(names.iter().any(|n| n == f), "{f}: {names:?}");
    }
    assert!(on("one", &["dec", "_callee"]).contains("_panic("));
    let slots = rows(&on("one", &["class", "slots", "Foo"]));
    assert!(
        slots.len() == 2
            && slots[0]["target"] == "Foo::bar"
            && slots[1]["value"] == "fffffe000700a010"
            && slots[1].get("target").is_none(),
        "the second is the kernel's: {slots:?}"
    );

    // The kernel is an image too.
    let d = json_obj(
        "the kernel",
        &gd_ok(&["open", "kc_new", "--kext", "com.apple.kernel"]),
    );
    assert_eq!(d["program"], "kernel", "{d}");
    assert!(on("kernel", &["fn", "ls"]).contains("OSObject::release"));

    // A name close to none, one of several, a file that is no kernelcache.
    for (file, kext, want, tip) in [
        (
            "kc_new",
            "onee",
            "no kext onee among the 4 images",
            "did you mean com.test.one?",
        ),
        (
            "kc_new",
            "test",
            "no kext test among the 4 images",
            "com.test.new?",
        ),
        (
            "iokit.o",
            "one",
            "--kext one: iokit.o is not a kernelcache",
            "decompressed",
        ),
    ] {
        let (_, err) = gd_err(&["open", file, "--kext", kext]);
        assert!(err.contains(want) && err.contains(tip), "{kext}: {err}");
    }
    let (code, _) = gd_err(&["open", "kc_new", "--kext", "one", "--arch", "arm64e"]);
    assert_eq!(code, Some(2), "one part of a file");
}

/// `sym copy`: the names of what a kext uses in the kernel, from the
/// kernelcache's file or from a program.
fn sym_copy() {
    // A structure of its class made before: its inherited slot has no name.
    on("one", &["type", "field", "Foo", "0x8", "count", "int"]);
    let vtbl = || on("one", &["type", "get", "Foo_vtbl"]);
    let release = || rows(&on("one", &["class", "slots", "Foo"]))[1]["target"].clone();
    let counts = || {
        let d = json_obj("info", &on("one", &["info"]));
        (d["functions"].clone(), d["exports"].clone())
    };
    assert!(vtbl().contains("slot_0x8"), "{}", vtbl());
    assert!(!on("one", &["dec", "_direct"]).contains("_panic"));
    let called = || rows(&on("one", &["cg", "callees", "_direct"]));
    let to = |c: &[Json]| {
        let r = c.iter().find(|r| r["address"] == "fffffe000700a000");
        r.unwrap_or_else(|| panic!("no call of the kernel: {c:?}"))
            .clone()
    };
    let unnamed = to(&called());
    assert!(
        unnamed["outside"] == true && unnamed["name"].is_null(),
        "{unnamed}"
    );

    // By hand: an address it uses, and no other.
    on("one", &["sym", "rename", "fffffe000700a000", "early"]);
    assert!(on("one", &["dec", "_direct"]).contains("early("));
    on("one", &["undo"]);
    let (_, err) = gd_err(&["-d", "one", "sym", "rename", "fffffe000700a004", "x"]);
    assert!(err.contains("is not in memory"), "{err}");

    // Another build's names aren't this kext's.
    let (_, err) = gd_err(&["-d", "one", "sym", "copy", "kc_old"]);
    assert!(
        err.contains("this program isn't from that kernelcache: its com.test.two is another build"),
        "{err}"
    );

    let before = counts();
    let d = json_obj("sym copy", &on("one", &["sym", "copy", "kc_new"]));
    assert!(
        d["named"] == 3 && d["addresses"] == 3 && d["slots"] == 1 && d.get("kept").is_none(),
        "{d}"
    );
    let c = on("one", &["dec", "_direct"]);
    assert!(c.contains("_panic("), "a call with no stub: {c}");
    assert_eq!(to(&called())["name"], "_panic");
    assert_eq!(release(), "OSObject::release", "demangled");
    assert!(vtbl().contains("pointer release;"), "{}", vtbl());
    for at in ["_panic", "fffffe000700a000"] {
        let r = rows(&on("one", &["cg", "callers", at]));
        assert!(
            r.iter().any(|r| r["name"] == "_direct"),
            "with no stub: {r:?}"
        );
    }
    let r = rows(&on("one", &["xref", "to", "_panic"]));
    assert!(r.iter().any(|r| r["loc"] == "_direct+0x4"), "{r:?}");
    assert!(
        !on("one", &["export"]).contains("sym rename"),
        "no work of the user's"
    );
    assert_eq!(counts(), before, "the kernel's are not the kext's");
    let (_, err) = gd_err(&["-d", "one", "dec", "OSObject::release"]);
    assert!(err.contains("is in another image: no code"), "{err}");

    // Again, by the alias of the whole kernelcache, whose program has none
    // of its names: nothing to name, and a name set since stays.
    let out = gd(&["open", "kc_new", "--no-analyze"]);
    let note = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        note.contains(
            "opening its 4 images as one program (`gd open kc_new --kext BUNDLE` opens one)"
        ),
        "{note}"
    );
    ok(&["open", "kc_new"], out);
    on("one", &["sym", "rename", "OSObject::release", "mine"]);
    let d = json_obj("again", &on("one", &["sym", "copy", "kc_new"]));
    assert!(d["named"] == 0 && d["kept"] == 1, "{d}");
    assert_eq!(release(), "OSObject::mine");
    on("one", &["undo"]);
    assert_eq!(release(), "OSObject::release");

    // One undo takes the names back.
    on("one", &["undo"]);
    assert!(release().is_null() && vtbl().contains("slot_0x8"));
    assert!(!on("one", &["dec", "_direct"]).contains("_panic"));

    // From a program that holds the kernel.
    let d = json_obj("from a program", &on("one", &["sym", "copy", "kernel"]));
    assert_eq!(d["named"], 3, "{d}");
    assert_eq!(release(), "OSObject::release");
    let r = rows(&on("kernel", &["xref", "to", "_panic", "--in", "one"]));
    assert!(r.iter().any(|r| r["loc"] == "_direct+0x4"), "--in: {r:?}");
    let (_, err) = gd_err(&["-d", "one", "sym", "copy", "one"]);
    assert!(err.contains("OTHER is this program"), "{err}");
}

/// The external methods of a kext whose call of the kernel, which hands
/// their table over, has no name until `sym copy`.
fn sym_copy_client() {
    let d = json_obj("open", &gd_ok(&["open", "kc_new", "--kext", "new"]));
    assert!(
        d["tail_calls"] == 1 && d["classes_typed"] == 1 && d.get("dispatch_tables").is_none(),
        "{d}"
    );
    let c = on("new", &["dec", "Client::externalMethod", "-o", "c"]);
    assert!(
        c.contains("func_0x") && !c.contains("halt_baddata"),
        "a jump into the kernel is a call:\n{c}"
    );
    let methods = || rows(&on("new", &["class", "external"]));
    assert!(methods().is_empty(), "{:?}", methods());
    let said = || {
        let out = gd(&["-d", "new", "class", "external"]);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(said().contains("`gd sym copy KERNELCACHE`"), "{}", said());
    let slots = || on("new", &["type", "get", "Client_vtbl"]);
    assert!(slots().contains("slot_0x8"), "{}", slots());
    let d = json_obj("sym copy", &on("new", &["sym", "copy", "kc_new"]));
    assert!(
        d["dispatch_tables"] == 1 && d["external_methods_named"] == 2,
        "{d}"
    );
    let r = methods();
    assert!(
        r.len() == 2
            && r[0]["target"] == "Client::externalMethod_0"
            && r[1]["target"] == "Client::externalMethod_1"
            && r[1]["scalars_in"] == 1,
        "{r:?}"
    );
    assert!(!said().contains("sym copy"), "{}", said());
    let c = on("new", &["dec", "Client::externalMethod", "-o", "c"]);
    assert!(
        c.contains("= IOUserClient2022::dispatchExternalMethod") && c.contains(",2,this,"),
        "a tail call of the kernel:\n{c}"
    );
    let found = || json_obj("info", &on("new", &["info"]))["recovered"].clone();
    assert_eq!(found()["external_methods_named"], 2, "{}", found());
    let work = |e: &str| e.lines().filter(|l| !l.starts_with('#')).count();
    let e = on("new", &["export"]);
    assert!(slots().contains("release;"), "{}", slots());
    assert_eq!(work(&e), 0, "no work of the user's: {e}");
    on("new", &["undo"]);
    assert!(methods().is_empty() && found()["external_methods_named"].is_null());
}

/// `diff images`: two kernelcache files, in a directory with no project.
fn diff_images() {
    let dir = base().join("kcs");
    std::fs::create_dir_all(&dir).unwrap();
    for f in ["kc_old", "kc_new", "hello"] {
        std::fs::copy(ws().join(f), dir.join(f)).unwrap();
    }
    let run = |args: &[&str]| {
        let out = gd_in(&dir, args, &[]);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (
            out.status.code(),
            rows(&String::from_utf8_lossy(&out.stdout)),
            err,
        )
    };
    let col = |rows: &[Json], fields: &str| -> Vec<String> {
        let of = |r: &Json, k: &str| match r.get(k) {
            None | Some(Json::Null) => "-".into(),
            Some(Json::String(s)) => s.clone(),
            Some(v) => v.to_string(),
        };
        let row = |r| fields.split(' ').map(|k| of(r, k)).collect::<Vec<_>>();
        rows.iter().map(|r| row(r).join(" ")).collect()
    };
    let (_, r, err) = run(&["-d", "kc_old", "diff", "images", "--vs", "kc_new"]);
    assert_eq!(
        col(
            &r,
            "image changed numbers only_here only_there functions only"
        ),
        [
            "com.test.one 3 2 1 1 12 -",
            "com.test.old - - - - 1 this",
            "com.test.new - - - - 5 other"
        ]
    );
    assert!(
        err.contains("3 images in both: 1 differ, 2 have the same code"),
        "{err}"
    );
    // One's functions, by the last part of its name: one side's, then the
    // least alike, those with another number last.
    let (_, r, err) = run(&["-d", "kc_old", "diff", "images", "--vs", "kc_new", "one"]);
    assert_eq!(
        col(&r, "name other only changed numbers"),
        [
            "_gone - this - -",
            "- Foo::added other - -",
            "_field - - code -",
            "Foo::bar - - code -",
            "_callee - - calls -",
            "_line - - numbers 100 -> 103",
            "_f.cold.2 - - numbers 22 -> 24"
        ]
    );
    assert!(
        err.contains(
            "com.test.one: 6 functions the same, 5 changed, 1 only here, 1 only in kc_new"
        ),
        "{err}"
    );
    let filter = "changed AND NOT numbers";
    let (_, r, _) = run(&[
        "-d", "kc_old", "diff", "images", "--vs", "kc_new", "one", "-f", filter,
    ]);
    assert_eq!(col(&r, "name"), ["_field", "Foo::bar", "_callee"]);

    // By alias: the file it was opened from, a kext's kernelcache too.
    std::fs::write(
        dir.join(".gd.toml"),
        "[db]\ndefault = \"old\"\nold = \"kc_old\"\n\
         one = { kernelcache = \"kc_new\", kext = \"com.test.one\" }\nhi = \"hello\"\n",
    )
    .unwrap();
    for other in ["kc_new", "one"] {
        let (_, r, err) = run(&["diff", "images", "--vs", other, "-f", "changed"]);
        assert_eq!(col(&r, "image"), ["com.test.one"], "{other}: {err}");
    }
    for (other, image, want) in [
        ("old", None, "OTHER is this kernelcache"),
        ("hello", None, "hello is not a kernelcache"),
        ("hi", None, "hi is not a kernelcache"),
        ("kc_new", Some("nope"), "no kext nope among the 5 images"),
    ] {
        let args = [
            Some("diff"),
            Some("images"),
            image,
            Some("--vs"),
            Some(other),
        ];
        let (code, _, err) = run(&args.into_iter().flatten().collect::<Vec<_>>());
        assert!(code != Some(0) && err.contains(want), "{other}: {err}");
    }
    assert!(!dir.join("projects").exists());
    let (_, r, _) = run(&["status"]);
    assert!(r.iter().all(|r| r["project"] != "kcs"), "no bridge: {r:?}");
}

/// `open --image`: an image of a split dyld shared cache.
fn shared_cache() {
    // The cache alone is no program, nor is a part of it.
    let (code, err) = gd_err(&["open", "dsc"]);
    assert!(
        code == Some(2)
            && err.contains("error: dsc is a dyld shared cache of 3 images: which one?")
            && err.contains("tip: `gd open dsc --image QuartzCore` opens one"),
        "{err}"
    );
    let (_, err) = gd_err(&["open", "dsc.01", "--image", "libfoo"]);
    assert!(err.contains("tip: the cache is the file without"), "{err}");

    let out = gd(&["open", "dsc", "--image", "LIBFOO"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let d = json_obj("open --image", &ok(&["open", "--image"], out));
    assert!(d["program"] == "libfoo" && d["functions"] == 4, "{d}");
    assert_eq!(d["tail_calls"], 2, "at the end of _foo and -[Foo run]: {d}");
    assert!(
        err.contains("[gd] libfoo = dsc (/usr/lib/libfoo.dylib) in .gd.toml"),
        "{err}"
    );
    let r = rows(&gd_ok(&["ls", "-f", "image EXISTS"]));
    assert!(
        r.len() == 1 && r[0]["image"] == "/usr/lib/libfoo.dylib" && r[0]["file"] == "dsc",
        "ls: {r:?}"
    );
    let d = json_obj(
        "again",
        &gd_ok(&["open", "libfoo", "--image", "/usr/lib/libfoo.dylib"]),
    );
    assert!(
        d["program"] == "libfoo" && d.get("analyzed").is_none(),
        "opened, not imported: {d}"
    );

    let c = on("libfoo", &["dec", "_foo"]);
    assert!(
        c.contains("func_0x000180011010(") && !c.contains("halt_baddata"),
        "the tail call: {c}"
    );

    // A local function by its name in the cache's `.symbols`, and what the
    // cache's chained pointers point to.
    let r = rows(&on("libfoo", &["fn", "ls"]));
    let helper = r.iter().find(|r| r["name"] == "_helper");
    assert_eq!(
        helper.map(|r| &r["address"]),
        Some(&"180005820".into()),
        "{r:?}"
    );
    let r = rows(&on(
        "libfoo",
        &["mem", "read", "_table", "--as", "ptr", "-n", "4"],
    ));
    let to: Vec<_> = r.iter().map(|r| r["value"].as_str().unwrap()).collect();
    assert_eq!(
        to,
        ["180005820", "8000000180005c00", "180021008", "180005800"],
        "signed, tagged, another image's: {r:?}"
    );
    assert!(
        r[0]["target"] == "_helper" && r[3]["target"] == "_foo",
        "{r:?}"
    );

    for (file, option, name, want, tip) in [
        (
            "dsc",
            "--image",
            "libbar",
            "no image libbar",
            "libbar.1.dylib?",
        ),
        (
            "dsc",
            "--kext",
            "libfoo",
            "--kext libfoo: dsc is not a kernelcache",
            "gd open dsc --image libfoo",
        ),
        (
            "kc_new",
            "--image",
            "one",
            "--image one: kc_new is not a dyld shared cache",
            "gd open kc_new --kext one",
        ),
    ] {
        let (_, err) = gd_err(&["open", file, option, name]);
        assert!(err.contains(want) && err.contains(tip), "{name}: {err}");
    }

    // One of its files gone, before any program is made.
    let (part, gone) = (ws().join("dsc.04.dyldlinkedit"), ws().join("gone"));
    std::fs::rename(&part, &gone).unwrap();
    let (_, err) = gd_err(&["open", "dsc", "--image", "libobjc.A"]);
    std::fs::rename(&gone, &part).unwrap();
    assert!(
        err.contains("error: dsc.04.dyldlinkedit is missing: the image has a part in it"),
        "{err}"
    );
}

/// `sym copy` of a shared cache: calls through the stubs between its
/// images, and the slots they share.
fn shared_names() {
    let c = on("libfoo", &["dec", "_foo"]);
    assert!(c.contains("func_0x000180011000()"), "{c}");
    // A class's names lie outside its image, but for its symbols.
    let class = || {
        let r = rows(&on("libfoo", &["class", "ls"]));
        assert!(r.len() == 2 && r[0]["class"] == "Base", "{r:?}");
        assert!(
            r[0]["categories"] == serde_json::json!(["More", "Rest"]),
            "a category of another image's class, made of two: {r:?}"
        );
        assert!(r[1]["class"] == "Foo" && r[1]["size"] == 16, "{r:?}");
        r[1]["bases"].clone()
    };
    assert_eq!(class(), Json::Null);
    let d = json_obj("sym copy", &on("libfoo", &["sym", "copy", "dsc"]));
    // two stubs, two islands, a slot, _bar_data, a class, the names of
    // another and of a category, and what is past _bar_data
    assert!(d["named"] == 9 && d["addresses"] == 10, "{d}");
    assert_eq!(class(), serde_json::json!(["Base"]));
    for (class, method) in [("Foo", "-[Foo run]"), ("Base", "-[Base(Rest) stop]")] {
        let r = rows(&on("libfoo", &["class", "slots", class]));
        assert!(r.len() == 1 && r[0]["target"] == method, "{r:?}");
    }
    let c = on("libfoo", &["dec", "-[Foo run]"]);
    assert!(
        c.contains("-[Foo run](") && c.contains("return 8;"),
        "what objc_autoreleaseReturnValue gives back: {c}"
    );
    let c = on("libfoo", &["export"]);
    assert!(!c.contains("objc"), "types the names brought: {c}");
    let c = on("libfoo", &["dec", "_foo"]);
    for want in [
        "_bar();",
        "_objc_msgSend_greet_(",
        "_PTR__bar_data",
        "_bar2(",
    ] {
        assert!(c.contains(want), "{want}: {c}");
    }
    // The selector's stub is a message, wherever it lies.
    let r = rows(&on("libfoo", &["find", "calls", "greet:"]));
    assert!(
        r.len() == 1 && r[0]["send"] == "stub" && r[0]["loc"] == "_foo+0x8",
        "{r:?}"
    );
    let (_, err) = gd_err(&["-d", "one", "sym", "copy", "dsc"]);
    assert!(
        err.contains("this program isn't from that dyld shared cache: it has no image at"),
        "{err}"
    );
}
