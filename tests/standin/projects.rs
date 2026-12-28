//! Projects: whose one is, its copies, taking and deleting it.

use super::*;

/// What goes is what gd looked at: the bridge refuses when it isn't.
#[test]
fn what_goes_is_what_was_looked_at() {
    let p = Place::new();
    let refuses = Arc::new(Mutex::new(None::<&str>));
    let bridge = |project: &str, programs: &[&str]| {
        let refuses = refuses.clone();
        p.bridge_by(project, programs, move |cmd, r| {
            let of = r["prog"].as_str().unwrap_or_default();
            let changed = *refuses.lock().unwrap() == r["args"]["program"].as_str();
            match cmd {
                "annotations" => Say::Data(json!({"rows": [], "state": format!("{of}.7")})),
                "import" | "delete_program" if changed && r["args"]["check"] != true => Say::No(
                    "bad_state",
                    "v1 has changed since gd looked at it: it stays",
                ),
                _ => Say::Data(json!({"language": "x86"})),
            }
        })
    };
    let agx = bridge("agx", &["kext"]);
    let states = |asked: &Asked, cmd: &str| -> Vec<Json> {
        let args = asked.args(cmd).into_iter().filter(|a| a["check"] != true);
        args.map(|a| a["state"].clone()).collect()
    };
    p.gd(&["open", "kext", "--fresh"]);
    assert_eq!(states(&agx, "import"), ["kext.7"]);
    p.gd(&["rm", "kext"]);
    p.gd(&["rm", "agx:kext", "--force"]);
    assert_eq!(
        states(&agx, "delete_program"),
        [json!("kext.7"), Json::Null]
    );

    let old = bridge("old", &["v1", "v2", "v3"]);
    *refuses.lock().unwrap() = Some("v2");
    let r = p.gd(&["rm", "old:v1", "old:v2"]);
    assert!(
        r.code == Some(1) && r.err.contains("[gd] deleted old:v1") && r.err.contains("it stays"),
        "{r:?}"
    );
    let r = p.gd(&["proj", "rm", "old"]);
    assert!(r.code == Some(1) && r.err.contains("it stays"), "{r:?}");
    assert_eq!(
        states(&old, "delete_program"),
        ["v1.7", "v2.7", "v1.7", "v2.7"]
    );
    assert!(p.at("projects/old.gpr").exists());
}

/// Two directories of one name: each has its project.
#[test]
fn a_project_is_one_directorys() {
    let p = Place::new();
    for file in ["a/src/tool", "b/src/tool", "b/src/other", "c/src/tool"] {
        p.file(file, file);
    }
    // as a project Ghidra made
    let (first, _) = p.importer("src", &[("tool", Some("a/src/tool"))], || None);
    let r = p.gd_in("a/src", &["open", "tool"]);
    assert!(
        r.code == Some(0) && r.err.contains("[gd] tool = tool in .gd.toml"),
        "{r:?}"
    );
    let (second, _) = p.importer("src-2", &[], || None);
    let r = p.gd_in("b/src", &["open", "tool"]);
    assert!(
        r.out == "imported tool: x86\n"
            && r.err.contains("[gd] the project is src-2: src has ")
            && r.err.contains("/a/src/tool\n"),
        "{r:?}"
    );
    assert_eq!((first.count("import"), second.count("import")), (0, 1));
    let of = |dir: &str| std::fs::read_to_string(p.at(dir).join(".gd.toml")).unwrap();
    assert!(
        of("b/src").contains("project = \"src-2\""),
        "{}",
        of("b/src")
    );

    // a directory whose .gd.toml is lost gets its project again
    std::fs::remove_file(p.at("b/src/.gd.toml")).unwrap();
    let r = p.gd_in("b/src", &["open", "other"]);
    assert!(of("b/src").contains("project = \"src-2\""), "{r:?}");

    // in a project that is shared, a program is of the file it was made of
    p.file("c/src/.gd.toml", "project = \"src\"\n");
    for fresh in [None, Some("--fresh")] {
        let args = ["open", "tool"]
            .into_iter()
            .chain(fresh)
            .collect::<Vec<_>>();
        let r = p.gd_in("c/src", &args);
        assert!(
            r.code == Some(2)
                && r.err
                    .contains("error: project src has a program tool made of ")
                && r.err.contains("/c/src/tool --name ALIAS` imports it")
                && r.err.contains("`-d src:tool` is that program"),
            "{r:?}"
        );
    }
    assert_eq!(first.count("import"), 0);
}

/// A program and its copy have one id, and go through the same states.
#[test]
fn a_copy_of_a_project_is_another() {
    let p = Place::new();
    let [_, copy, new] = [("agx", "1"), ("copy", "1"), ("new", "2")].map(|(project, id)| {
        p.bridge(project, &["kext"], move |cmd| match cmd {
            "revision" => Say::Data(json!({"id": id, "state": "5"})),
            _ => Say::Data(one_function()),
        })
    });
    let same = |args: &[&str]| {
        let r = p.gd(args);
        assert_eq!(r.code, Some(0), "{args:?}: {r:?}");
    };
    same(&["diff", "prog", "--vs", "copy:kext"]);
    same(&["diff", "prog", "--vs", "new:kext"]);
    // kept, but not for the copy
    same(&["diff", "prog", "--vs", "new:kext"]);
    assert_eq!(new.count("fingerprints"), 1);
    same(&["-d", "copy:kext", "diff", "prog", "--vs", "new:kext"]);
    assert_eq!(
        (copy.count("fingerprints"), new.count("fingerprints")),
        (2, 2)
    );
    let r = p.gd(&["diff", "prog", "--vs", "kext"]);
    assert!(r.err.contains("error: kext is this program"), "{r:?}");
}

#[test]
fn a_project_is_deleted_or_an_error() {
    let p = Place::new();
    p.has("agx", &["kext"]);
    let mode = |mode| {
        let dir = p.at("projects/agx.rep/idata/00");
        std::fs::set_permissions(dir, PermissionsExt::from_mode(mode)).unwrap();
    };
    let rm = || p.gd(&["proj", "rm", "agx", "--force"]);
    mode(0o500);
    let r = rm();
    mode(0o700);
    assert!(
        r.code == Some(1) && r.out.is_empty() && r.err.contains("agx.rep: Permission denied"),
        "{r:?}"
    );
    assert!(!p.at("state/gd/deleted.jsonl").exists());
    // it is still one
    assert_eq!(rm().out, "deleted project agx\n");
    assert_eq!(std::fs::read_dir(p.at("projects")).unwrap().count(), 0);
}

#[test]
fn a_project_stays_while_a_bridge_starts_on_it() {
    let p = Place::new();
    p.has("old", &["v1"]);
    // as the gd that starts one
    p.file(p.state("old").join("starting"), "");
    let starting = std::fs::File::open(p.state("old").join("starting")).unwrap();
    starting.lock().unwrap();
    let mut rm = p
        .command(&["proj", "rm", "old", "--force"])
        .spawn()
        .unwrap();
    let closed = p.gd(&["-d", "old:", "close"]);
    assert_eq!(closed.code, Some(0), "{closed:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(rm.try_wait().unwrap().is_none());
    assert!(p.at("projects/old.gpr").exists() && p.at("projects/old.rep").exists());
    drop(starting);
    assert!(rm.wait().unwrap().success());
    assert!(!p.at("projects/old.gpr").exists() && !p.state("old").exists());
}

/// The bridge goes on with an import whose gd is gone.
#[test]
fn an_import_under_way_has_its_project() {
    let p = Place::new();
    for dir in ["a", "b", "c"] {
        p.file(format!("{dir}/src/tool"), dir);
    }
    let fails = Arc::new(Mutex::new(Some(Say::Fail("no loader"))));
    let next = fails.clone();
    let (first, _) = p.importer("src", &[], move || next.lock().unwrap().take());
    // one that failed leaves the project free
    let r = p.gd_in("a/src", &["open", "tool"]);
    assert!(r.code == Some(1) && r.err.contains("no loader"), "{r:?}");
    *fails.lock().unwrap() = Some(Say::Never);
    let r = p.gd_in("b/src", &["open", "tool", "--timeout", "1"]);
    assert!(
        r.code == Some(1) && r.err.contains("no reply in 1s"),
        "{r:?}"
    );
    assert_eq!(first.count("import"), 2, "both had it");
    // it isn't there yet
    let there = p.at("projects/src.rep/idata/00");
    while !there.join("00000000.prp").exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::fs::rename(&there, p.at("aside")).unwrap();
    let (second, _) = p.importer("src-2", &[], || None);
    let r = p.gd_in("c/src", &["open", "tool"]);
    assert!(
        r.out == "imported tool: x86\n"
            && r.err.contains("[gd] the project is src-2: src has ")
            && r.err.contains("/b/src/tool\n"),
        "{r:?}"
    );
    assert_eq!((first.count("import"), second.count("import")), (2, 1));
    // now it is
    std::fs::rename(p.at("aside"), &there).unwrap();
    let r = p.gd_in("b/src", &["open", "tool"]);
    assert!(
        r.out == "opened tool: x86\n"
            && !r.err.contains("tool isn't")
            && !r.err.contains("changed"),
        "{r:?}"
    );
}

/// A slice is imported from a copy, which gd deletes when it ends: not
/// before the bridge has read it.
#[test]
fn a_copy_stays_until_it_is_read() {
    let there = Arc::new(Mutex::new(Vec::new()));
    let seen = there.clone();
    let args = ["open", "fat", "--arch", "arm64"];
    let (r, _) = signalled(&args, "import", TERM, move |looks, args| {
        let copy = PathBuf::from(args["path"].as_str().unwrap());
        seen.lock().unwrap().push((copy.exists(), copy));
        json!({"state": "running", "loaded": looks >= 3})
    });
    assert!(r.err.contains("import of fat_arm64 goes on"), "{r:?}");
    let there = there.lock().unwrap();
    assert!(there.len() == 4 && there.iter().all(|t| t.0), "{there:?}");
    assert!(!there[0].1.exists(), "it goes with gd");
}

/// Two directories of one name, each new: the second looks again once the
/// bridge is there.
#[test]
fn a_new_project_is_taken_once() {
    let p = Place::new();
    p.file("a/src/tool", "a");
    p.file("b/src/tool", "b");
    let taken = AtomicUsize::new(0);
    let mark = p.at("projects/src.rep/gd/used/tool");
    let its = p.at("a/src/tool");
    let first = p.bridge("src", &[], move |cmd| {
        // the other one's gd was as fast
        if cmd == "ping" && taken.fetch_add(1, Ordering::SeqCst) == 0 {
            std::fs::create_dir_all(mark.parent().unwrap()).unwrap();
            std::fs::write(&mark, [its.to_str().unwrap(), "/", ""].join("\0")).unwrap();
        }
        Say::Data(json!({"language": "x86"}))
    });
    let (second, _) = p.importer("src-2", &[], || None);
    let r = p.gd_in("b/src", &["open", "tool"]);
    assert_eq!(r.out, "imported tool: x86\n", "{r:?}");
    assert_eq!((first.count("import"), second.count("import")), (0, 1));
    let of = std::fs::read_to_string(p.at("b/src/.gd.toml")).unwrap();
    assert!(of.contains("project = \"src-2\""), "{of}");
}
