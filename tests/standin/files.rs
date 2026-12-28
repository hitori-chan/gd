//! The file a program is of: changed, moved, another part of it, twice at once.

use super::*;

/// `open --fresh`: what was set is in the program, in a file, or in both.
#[test]
fn what_was_set_outlives_an_import() {
    let set = || {
        let rows = json!([["sym", "rename", "0x1000", "mine"]]);
        Say::Data(json!({"rows": rows, "program": "kext"}))
    };
    let none = || Say::Data(json!({"rows": []}));
    // what is set after the import, what that says, whether the file stays
    type Answer = fn() -> Say;
    let gone = || Say::Fail("interrupted");
    let cases: [(Answer, Answer, bool); 8] = [
        (none, || Say::Data(json!({"language": "x86"})), true),
        (set, || Say::Fail("no loader"), false),
        // replaced, and then something failed
        (none, || Say::Fail("cancelled"), true),
        (|| Say::Fail("no memory"), || Say::Fail("no memory"), true),
        // it goes on in the bridge
        (set, || Say::Never, true),
        // after Ctrl-C gd asks nothing more: the bridge's word is enough
        (
            gone,
            || Say::No("cancelled", "job 1 (import) cancelled: kext is as it was"),
            false,
        ),
        (
            gone,
            || Say::No("cancelled", "job 1 (import) cancelled before it started"),
            false,
        ),
        (
            none,
            || {
                Say::No(
                    "cancelled",
                    "job 1 (import) cancelled, but what it had changed by then stays",
                )
            },
            true,
        ),
    ];
    for (i, (then, import, stays)) in cases.into_iter().enumerate() {
        let p = Place::new();
        let asked = AtomicUsize::new(0);
        p.bridge("agx", &["kext"], move |cmd| match cmd {
            "annotations" if asked.fetch_add(1, Ordering::SeqCst) == 0 => set(),
            "annotations" => then(),
            "import" => import(),
            _ => Say::Data(json!({})),
        });
        let r = p.gd(&["-q", "open", "kext", "--fresh", "--timeout", "1"]);
        let kept: Vec<_> = std::fs::read_dir(p.at("state/gd/replaced"))
            .unwrap()
            .map(|f| f.unwrap().path())
            .collect();
        assert_eq!(kept.len(), usize::from(stays), "{i}: {r:?}");
        let said = kept.first().map(|f| {
            let text = std::fs::read_to_string(f).unwrap();
            assert!(text.ends_with("\nsym rename 0x1000 mine\n"), "{text}");
            format!(
                "[gd] kext held 1 setting: `gd -d kext batch {}` sets",
                f.display()
            )
        });
        assert_eq!(r.err.contains("[gd]"), stays, "{i}: {r:?}");
        assert!(said.is_none_or(|s| r.err.contains(&s)), "{i}: {r:?}");
    }
}

#[test]
fn what_cant_be_read_isnt_replaced() {
    let p = Place::new();
    let asked = p.bridge("agx", &["kext"], |cmd| match cmd {
        "annotations" => Say::Fail("no memory"),
        _ => Say::Data(json!({})),
    });
    let r = p.gd(&["-q", "open", "kext", "--fresh"]);
    assert!(
        r.code == Some(1)
            && r.err
                .contains("what you set in it can't be read: no memory")
            && r.err.contains("tip: `gd rm kext --force` deletes it"),
        "{r:?}"
    );
    assert_eq!(asked.count("import"), 0);
}

/// An alias's file under another: as if the file was given.
#[test]
fn an_aliass_file_opens_under_another() {
    let p = Place::new();
    let asked = p.bridge("agx", &["kext"], |_| Say::Data(json!({"language": "x86"})));
    let r = p.gd(&["open", "kext", "--name", "third"]);
    assert!(
        r.out == "imported third: x86\n" && r.err.contains("[gd] third = kext.bin in .gd.toml"),
        "{r:?}"
    );
    let sent = &asked.args("import")[0];
    let file = p.at("ws/kext.bin").canonicalize().unwrap();
    assert_eq!(
        (sent["program"].as_str(), sent["path"].as_str()),
        (Some("third"), file.to_str())
    );
    // its own name is no other
    let r = p.gd(&["open", "kext", "--name", "kext"]);
    assert_eq!(r.out, "opened kext: x86\n", "{r:?}");
    // the workspace's default, too; what has no file can't be
    p.bridge("old", &["v1"], |_| Say::Data(json!({"language": "x86"})));
    let r = p.gd(&["open", "--name", "fourth"]);
    assert_eq!(r.out, "imported fourth: x86\n", "{r:?}");
    let r = p.gd(&["open", "old:v1", "--name", "fifth"]);
    assert!(
        r.code == Some(2)
            && r.err
                .contains("error: --name fifth: old:v1 has no file here"),
        "{r:?}"
    );
    assert_eq!(asked.count("import"), 2);
}

/// A file's time, with nothing else of it changed.
fn touch(file: &Path, seconds: u64) {
    let f = std::fs::File::options().append(true).open(file).unwrap();
    let at = std::time::UNIX_EPOCH + Duration::from_secs(seconds);
    f.set_modified(at).unwrap();
}

#[test]
fn a_file_that_changed_is_told() {
    let p = Place::new();
    let (asked, _) = p.importer("agx", &[], || None);
    let file = p.at("ws/kext.bin");
    let open = |args: &[&str]| p.gd(&[&["open"], args].concat());
    let opened = |r: &Said, notes: &[&str]| {
        assert_eq!((r.code, &*r.out), (Some(0), "opened kext: x86\n"), "{r:?}");
        let said = r.err.lines().filter(|l| l.starts_with("[gd]")).count();
        let all = notes.iter().all(|n| r.err.contains(n));
        assert!(said == notes.len() && all, "{notes:?}: {r:?}");
    };
    touch(&file, 1000);
    assert_eq!(open(&["kext.bin"]).out, "imported kext: x86\n");
    opened(&open(&["kext.bin"]), &[]);
    // of the size and the time it had, it isn't read
    p.file("ws/kext.bin", "JUST BYTES");
    touch(&file, 1000);
    opened(&open(&["kext.bin"]), &[]);
    // with another time it is, once
    p.file("ws/kext.bin", "just bytes");
    touch(&file, 2000);
    opened(&open(&["kext"]), &[]);
    p.file("ws/kext.bin", "JUST BYTES");
    touch(&file, 2000);
    opened(&open(&["kext"]), &[]);

    touch(&file, 3000);
    let told = "kext.bin has changed since kext was imported: `gd open ";
    for args in [&["kext.bin"][..], &["kext"], &[]] {
        let r = open(args);
        opened(&r, &[told]);
        assert!(
            r.err.contains("ws/kext.bin --fresh` imports it again"),
            "{r:?}"
        );
    }
    assert_eq!(asked.count("import"), 1);
    assert_eq!(open(&["kext", "--fresh"]).out, "imported kext: x86\n");
    opened(&open(&["kext"]), &[]);
    // what the bridge says for gd alone
    let r = open(&["-o", "jsonl"]);
    assert_eq!(r.out, "{\"language\":\"x86\"}\n", "{r:?}");
}

/// Nothing says what it was made of but its hash.
#[test]
fn a_program_with_no_mark_is_of_the_file_with_its_hash() {
    let p = Place::new();
    p.file("ws/tool", "mine");
    p.file("ws/bare", "bare");
    let has = [
        ("tool", Some("another's")),
        ("bare", None),
        ("kext", Some("old bytes")),
    ];
    let (asked, programs) = p.importer("agx", &has, || None);
    for fresh in [None, Some("--fresh")] {
        let args: Vec<&str> = ["open", "tool"].into_iter().chain(fresh).collect();
        let r = p.gd(&args);
        assert!(
            r.code == Some(2)
                && r.err
                    .contains("error: project agx has a program tool made of another file")
                && r.err.contains("ws/tool --name ALIAS` imports it"),
            "{r:?}"
        );
    }
    // this workspace says that it is of its file
    let r = p.gd(&["open", "kext"]);
    assert!(
        r.out == "opened kext: x86\n"
            && r.err
                .contains("[gd] kext isn't made of kext.bin as it is now: `gd open "),
        "{r:?}"
    );
    let r = p.gd(&["open", "bare", "--fresh"]);
    let what = "error: project agx has a program bare made of a file gd doesn't know";
    assert!(r.code == Some(2) && r.err.contains(what), "{r:?}");
    let r = p.gd(&["open", "bare"]);
    assert!(
        r.out == "opened bare: x86\n"
            && r.err
                .contains("[gd] no telling whether bare is made of bare: it has no hash"),
        "{r:?}"
    );
    assert_eq!(asked.count("import"), 0);
    programs
        .lock()
        .unwrap()
        .insert("tool".into(), Some(sha256(b"mine")));
    let r = p.gd(&["open", "tool"]);
    assert!(
        r.out == "opened tool: x86\n" && r.err == "[gd] tool = tool in .gd.toml\n",
        "{r:?}"
    );
}

/// A program is of one part of its file.
#[test]
fn another_part_is_another_program() {
    let p = Place::new();
    fat(&p);
    p.importer("agx", &[], || None);
    let arch = |arch: &str| p.gd(&["open", "fat", "--arch", arch, "--name", "tool"]);
    assert_eq!(arch("arm64").out, "imported tool: x86\n");
    // the project is shared, or .gd.toml is lost
    p.file("ws/.gd.toml", "project = \"agx\"\n");
    let r = arch("x86_64");
    assert!(
        r.code == Some(2)
            && r.err
                .contains("error: project agx has a program tool made of fat (arm64)")
            && r.err
                .contains("ws/fat --arch x86_64 --name ALIAS` imports it"),
        "{r:?}"
    );
    assert_eq!(arch("arm64").out, "opened tool: x86\n");
}

/// Several at once: one imports, and all have the program.
#[test]
fn one_file_opens_twice_at_once() {
    let p = Place::new();
    p.file("ws/new", "new");
    p.file("other/.gd.toml", "project = \"agx\"\n");
    p.file("other/new", "another");
    let (asked, _) = p.importer("agx", &[], || None);
    let (same, another) = std::thread::scope(|s| {
        let same: Vec<_> = (0..4).map(|_| s.spawn(|| p.gd(&["open", "new"]))).collect();
        while asked.count("import") == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let another = p.gd_in("other", &["open", "new"]);
        let same: Vec<Said> = same.into_iter().map(|t| t.join().unwrap()).collect();
        (same, another)
    });
    let mut said: Vec<&str> = same.iter().map(|r| &*r.out).collect();
    said.sort_unstable();
    let opened = "opened new: x86\n";
    assert_eq!(
        said,
        ["imported new: x86\n", opened, opened, opened],
        "{same:?}"
    );
    assert!(
        another.code == Some(2)
            && another
                .err
                .contains("error: project agx has a program new made of "),
        "{another:?}"
    );
}
