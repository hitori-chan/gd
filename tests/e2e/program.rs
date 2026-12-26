//! Programs and their project: open, a second one, unsaved writes, the end.

use std::process::Stdio;

use serde_json::Value as Json;

use crate::harness::*;

#[test]
fn program() {
    subject(
        "program",
        &[],
        phases![
            open,
            second_program,
            unsaved_writes,
            cut_short,
            goes_on,
            teardown
        ],
    );
}

fn open() {
    // A first import makes the project, named after the directory, and
    // records the alias (the default: the first one).
    let out = gd(&["open", "hello"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let d = json_obj("open", &ok(&["open", "hello"], out));
    assert!(
        d["analyzed"] == true && d["functions"].as_u64() > Some(3),
        "open: {d}"
    );
    assert!(
        err.contains("[gd] hello = hello in .gd.toml"),
        "the alias note: {err}"
    );
    let toml = std::fs::read_to_string(ws().join(".gd.toml")).unwrap();
    assert!(
        toml.contains(&format!("project = \"{}\"", project()))
            && toml.contains("[db]")
            && toml.contains("default = \"hello\"")
            && toml.contains("hello = \"hello\""),
        ".gd.toml: {toml}"
    );
    // Again: the program it made, opened; nothing recorded twice.
    let out = gd(&["open", "hello"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let d = json_obj("open again", &ok(&["open", "hello"], out));
    assert_eq!(d["program"], "hello", "open again: {d}");
    assert!(!err.contains("hello = "), "no second note: {err}");
    // For people (and a pipe's default): one line.
    let out = gd_ok(&["open", "hello", "-o", "compact"]);
    assert!(out.starts_with("opened hello: "), "open line: {out}");
}

fn second_program() {
    // The same file under another alias, not analyzed.
    let out = gd(&["open", "hello", "--name", "hello2", "--no-analyze"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let d = json_obj("open --name", &ok(&["open"], out));
    assert_eq!(d["analyzed"], false, "--no-analyze: {d}");
    assert!(err.contains("hello2 = hello in .gd.toml"), "{err}");
    // -d scopes one command; the default stays hello.
    let program = |args: &[&str]| {
        json_obj(
            "info",
            &gd_ok(&[args, &["info", "--fields", "program"]].concat()),
        )["program"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(program(&["-d", "hello2"]), "hello2");
    assert_eq!(program(&["-d", &in_project("hello2")]), "hello2");
    assert_eq!(program(&[]), "hello");
    let ls = rows(&gd_ok(&["ls"]));
    assert!(
        ls.len() == 2
            && ls[0]["name"] == "hello"
            && ls[0]["default"] == true
            && ls[1]["name"] == "hello2",
        "ls: {ls:?}"
    );
    // The bridge holds both (the current program is the one it imported
    // last).
    let st = rows(&gd_ok(&["status"]));
    let open = st
        .first()
        .map(|r| format!("{} {}", r["program"], r["also"]))
        .unwrap_or_default();
    assert!(
        st.len() == 1
            && st[0]["project"] == project()
            && open.contains("\"hello\"")
            && open.contains("\"hello2\""),
        "status: {st:?}"
    );
    // Nothing found in the default among several aliases: said where.
    let out = gd(&["find", "bytes", "dead1234beef5678"]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no rows in hello, the workspace default"),
        "the default named"
    );
    let (_, err) = gd_err(&["fn", "get", "no_such_fn_xyz"]);
    assert!(
        err.contains("tip: in hello, the workspace default (-d picks another program)"),
        "{err}"
    );

    let d = json_obj("open --analyze", &gd_ok(&["open", "hello2", "--analyze"]));
    assert!(d["functions"].as_u64() > Some(3), "open --analyze: {d}");
}

fn unsaved_writes() {
    // Writes wait in the bridge for a save: only `close --no-save`, `rm`
    // and a new import in the program's place drop them.
    for file in ["shapes", "pac.o"] {
        gd_ok(&["open", file, "--no-analyze"]);
    }
    let hello = ws().join("hello");
    let keep = ws().join("keep");
    let noted = |db: &str, text: &str| on(db, &["cmt", "ls", text]).contains("main");
    let writes = |db: &str| rows(&on(db, &["undo", "--list"])).len();

    // An import leaves the other programs open, undo history and all.
    std::fs::copy(&hello, &keep).unwrap();
    gd_ok(&["open", "keep", "--no-analyze"]);
    on("keep", &["cmt", "set", "main", "before import"]);
    std::fs::copy(&hello, ws().join("keep2")).unwrap();
    gd_ok(&["open", "keep2", "--no-analyze"]);
    assert!(noted("keep", "before import"), "a write after an import");
    assert_eq!(writes("keep"), 1, "the undo history after an import");

    // --fresh replaces a program once the new one is there.
    std::fs::write(&keep, "not a binary").unwrap();
    let (_, err) = gd_err(&["open", "keep", "--fresh"]);
    assert!(noted("keep", "before import"), "a failed --fresh");
    let aside = std::fs::read_dir(base().join("state/gd/replaced"));
    let aside = aside.into_iter().flatten().count();
    assert!(
        aside == 0 && !err.contains("keep held"),
        "it holds all: {err}"
    );
    assert_eq!(writes("keep"), 1, "the undo history after a failed --fresh");
    std::fs::copy(&hello, &keep).unwrap();
    gd_ok(&["open", "keep", "--fresh", "--no-analyze"]);
    assert!(!noted("keep", "before import"), "--fresh is a new import");
    let left: Vec<String> = rows(&gd_ok(&["ls", "-f", "name ^ keep"]))
        .iter()
        .map(|r| r["name"].to_string())
        .collect();
    assert_eq!(left, ["\"keep\"", "\"keep2\""], "--fresh leaves no copy");

    // Closed to make room for others: saved first.
    on("keep2", &["cmt", "set", "main", "before eviction"]);
    for db in ["hello", "hello2", "shapes", "pac.o"] {
        on(db, &["info", "--fields", "program"]);
    }
    assert!(noted("keep2", "before eviction"), "a write, evicted");
    assert_eq!(writes("keep2"), 0, "keep2 was closed meanwhile");

    // SIGTERM (a logout, a reboot) saves as `gd close` does.
    on("keep", &["cmt", "set", "main", "before sigterm"]);
    let endpoint = endpoint_file();
    let ef: Json = serde_json::from_str(&std::fs::read_to_string(&endpoint).unwrap()).unwrap();
    signal(ef["pid"].as_u64().unwrap() as i32, libc::SIGTERM);
    assert!(!endpoint.exists(), "its endpoint goes with it");
    assert!(noted("keep", "before sigterm"), "a write after a SIGTERM");
    for db in ["keep", "keep2"] {
        gd_ok(&["rm", db, "--force"]);
    }
}

/// The bridge gets `sig` and is gone.
fn signal(pid: i32, sig: i32) {
    assert_eq!(unsafe { libc::kill(pid, sig) }, 0);
    let t = std::time::Instant::now();
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(t.elapsed().as_secs() < 30, "the bridge exits on {sig}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// An import that doesn't come to its end leaves no program that looks
/// like one: the next `open` imports the file.
fn cut_short() {
    std::fs::copy(ws().join("shapes"), ws().join("cut")).unwrap();
    let named = || gd_ok(&["ls", "-f", "name ^ cut", "-o", "ids", "--fields", "name"]);
    let under_way = || {
        let c = spawn(&ws(), &["open", "cut"], &[], Stdio::piped());
        let t = std::time::Instant::now();
        while !named().contains("cut.importing") {
            assert!(t.elapsed().as_secs() < 60, "no import: {}", named());
        }
        c
    };
    // Ctrl-C
    interrupt(under_way());
    assert_eq!(named(), "", "a cancelled import");
    // Out of memory, or a power cut.
    let c = under_way();
    let ef = std::fs::read_to_string(endpoint_file()).unwrap();
    let ef: Json = serde_json::from_str(&ef).unwrap();
    signal(ef["pid"].as_u64().unwrap() as i32, libc::SIGKILL);
    assert!(!c.wait_with_output().unwrap().status.success());
    let d = json_obj("open", &gd_ok(&["open", "cut"]));
    let bare = json_obj("info", &on("shapes", &["info"]));
    assert_eq!(bare["analyzed"], false, "{bare}");
    assert_eq!(d["analyzed"], true, "{d}");
    assert!(
        d["functions"].as_u64() > bare["functions"].as_u64(),
        "{d} {bare}"
    );
    assert_eq!(named().trim(), "cut");
    gd_ok(&["rm", "cut", "--force"]);
}

/// SIGTERM, as `timeout` sends it: an import and an analysis go on.
fn goes_on() {
    let jobs = || json_obj("jobs", &gd_ok(&["raw", "jobs"]));
    // Stopped once its job is there, for as long as it takes to be in time.
    let stopped = |args: &[&str], again: &dyn Fn()| {
        for _ in 0..10 {
            let c = spawn(&ws(), args, &[], Stdio::null());
            let from = format!("gd-{}", c.id());
            let job = loop {
                let j = jobs();
                let mut all = vec![j["active"].clone()];
                all.extend(j["recent"].as_array().unwrap().clone());
                let is = |j: &&Json| {
                    j["from"] == from.as_str() && (j["cmd"] == "import" || j["cmd"] == "analyze")
                };
                if let Some(j) = all.iter().find(is) {
                    break j["id"].clone();
                }
            };
            if let Some(err) = signalled(c, libc::SIGTERM) {
                return (job, err);
            }
            again();
        }
        panic!("done before it was stopped: {args:?}");
    };
    let ended = |job: &Json| {
        wait_for_jobs(0);
        let j = json_obj(
            "job",
            &gd_ok(&["raw", "jobs", &format!("{{\"job_id\": {job}}}")]),
        );
        assert_eq!(j["state"], "done", "{j}");
    };
    std::fs::copy(ws().join("shapes"), ws().join("on")).unwrap();
    std::fs::copy(fixtures().join("fat.o"), ws().join("part.o")).unwrap();
    // A slice is read from a copy, which goes with the gd that made it.
    for (file, alias) in [("on", "on"), ("part.o", "part")] {
        let gone = || drop(gd_ok(&["rm", alias, "--force"]));
        let (job, err) = stopped(&["open", file], &gone);
        let said =
            format!("stopped by SIGTERM: the import of {alias} goes on in the bridge (job {job})");
        assert!(
            err.contains(&said) && err.contains(&format!("/{file}` waits for it")),
            "{err}"
        );
        // The next one waits for that import, and makes none.
        let d = json_obj("open", &gd_ok(&["open", file]));
        assert!(d["program"] == alias && d["analyzed"] != false, "{d}");
        ended(&job);
    }
    let (job, err) = stopped(&["open", "on", "--analyze"], &|| {});
    assert!(err.contains("the analysis of on goes on"), "{err}");
    ended(&job);
    gd_ok(&["rm", "on", "--force"]);
    gd_ok(&["rm", "part", "--force"]);
}

fn teardown() {
    // Ghidra's class search was kept by the first bridge and taken by the
    // next ones; each has its own log.
    let logs = endpoint_file().with_file_name("bridge.log");
    let log = std::fs::read_to_string(&logs).unwrap();
    assert!(
        !log.contains("Searching for classes"),
        "searched again:\n{log:.2000}"
    );
    assert_eq!(
        log.matches("Using log file:").count(),
        1,
        "one start: {log:.2000}"
    );

    gd_ok(&["-d", "hello", "cmt", "set", "main", "worth keeping"]);
    let (_, err) = gd_err(&["proj", "rm", project()]);
    assert!(
        err.contains(&format!(
            "{}:hello holds 1 setting:\n  cmt set 0x",
            project()
        )) && err.contains(&format!("tip: `gd proj rm {} --force", project())),
        "{err}"
    );
    assert_eq!(
        msg("proj rm", &gd_ok(&["proj", "rm", project(), "--force"])),
        format!("deleted project {}", project())
    );
    assert!(
        !base()
            .join("projects")
            .join(format!("{}.gpr", project()))
            .exists()
    );
}
