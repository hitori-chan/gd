//! A bridge that starts, hangs, closes or is stopped, and what gd waits for.

use super::*;

#[test]
fn a_reply_comes_in_time_or_not() {
    let p = Place::new();
    p.bridge("agx", &["kext"], |cmd| match cmd {
        "save" => Say::Never,
        _ => Say::Data(json!({"language": "x86"})),
    });
    let r = p.gd(&["info", "--fields", "language"]);
    assert_eq!((r.code, &*r.out), (Some(0), "language  x86\n"), "{r:?}");
    let r = p.gd(&["save", "--timeout", "1"]);
    assert!(
        r.code == Some(1)
            && r.err
                .contains("no reply in 1s: the job may still be running"),
        "{r:?}"
    );
}

/// A bridge that answers nothing and holds the project, as a shell that
/// does `on_term` when it is terminated.
fn hung(p: &Place, project: &str, on_term: &str) -> Child {
    let lock = std::fs::File::create(p.at(format!("projects/{project}.lock~"))).unwrap();
    let child = jvm(p, project, on_term, Some(lock));
    p.publish(
        project,
        &json!({"pid": child.id(), "api": 0, "socket": "/nothing"}),
    );
    child
}

/// The process of a bridge: a shell with its arguments, that has `lock`.
fn jvm(p: &Place, project: &str, on_term: &str, lock: Option<std::fs::File>) -> Child {
    std::fs::create_dir_all(p.state(project)).unwrap();
    let mut sh = Command::new("sh");
    sh.args(["-c", &format!("trap '{on_term}' TERM; echo; read x")])
        .arg("bridge.Main")
        .arg(p.state(project))
        .arg(p.at("projects").join(project))
        .current_dir(p.state(project))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    if let Some(lock) = lock {
        // SAFETY: system calls, on a descriptor that is open there too.
        unsafe {
            let mut whole: libc::flock = std::mem::zeroed();
            whole.l_type = libc::F_WRLCK as _;
            sh.pre_exec(move || {
                let fd = lock.as_raw_fd();
                if libc::fcntl(fd, libc::F_SETLK, &raw const whole) != 0
                    || libc::fcntl(fd, libc::F_SETFD, 0) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = sh.spawn().unwrap();
    // its trap is set
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    child
}

/// The gd that started it was killed: the next one waits for it, and
/// starts none, which is an error here.
#[test]
fn a_bridge_that_starts_is_waited_for() {
    for locks in [false, true] {
        let p = Place::new();
        p.has("agx", &["kext"]);
        let lock = locks.then(|| std::fs::File::create(p.at("projects/agx.lock~")).unwrap());
        let mut starts = jvm(&p, "agx", "exit", lock);
        p.file(p.state("agx").join("starting"), &starts.id().to_string());
        p.file(p.state("agx").join("bridge.log"), "it writes this");
        let (mut endpoint, _) = p.listen("agx", |_, _| Say::Data(json!({"language": "x86"})));
        endpoint["pid"] = json!(starts.id());
        let r = p.gd_says(&["info", "--fields", "language"], || {
            p.publish("agx", &endpoint);
        });
        assert_eq!((r.code, &*r.out), (Some(0), "language  x86\n"), "{r:?}");
        assert!(
            r.err
                .contains("[gd] waiting for the bridge of agx, which is starting"),
            "{r:?}"
        );
        assert!(!p.state("agx").join("bridge.log.1").exists());
        let _ = starts.kill();
        let _ = starts.wait();
    }
}

#[test]
fn a_bridge_that_starts_no_more_is_not_waited_for() {
    let p = Place::new();
    p.has("agx", &["kext"]);
    let mut starts = jvm(&p, "agx", "exit", None);
    let starting = p.state("agx").join("starting");
    p.file(&starting, &starts.id().to_string());
    // it can be closed as any other
    let r = p.gd(&["close"]);
    assert_eq!(r.out, "closed agx (saved)\n", "{r:?}");
    assert!(starts.try_wait().unwrap().is_some());
    // gone, another process by now, or never there
    for pid in [starts.id(), std::process::id(), 0] {
        p.file(&starting, &pid.to_string());
        let r = p.gd(&["info"]);
        assert!(
            r.err.contains("is not a Ghidra install") && !r.err.contains("waiting"),
            "{r:?}"
        );
    }
    // it ends without having been ready
    let mut starts = jvm(&p, "agx", "exit", None);
    p.file(&starting, &starts.id().to_string());
    let r = p.gd_says(&["info"], || starts.kill().unwrap());
    let _ = starts.wait();
    assert!(
        r.err.contains("is not a Ghidra install") && r.err.contains("waiting"),
        "{r:?}"
    );
}

#[test]
fn closed_is_saved_or_an_error() {
    let log = "echo bridge: not everything is saved: disk full >bridge.log;";
    for (on_term, lost) in [
        ("rm endpoint; exit", None),
        (
            &format!("{log} rm endpoint; exit"),
            Some("ended with changes unsaved"),
        ),
        ("exit", Some("ended with changes unsaved")),
        ("", Some("did not end, and was killed")),
    ] {
        let p = Place::new();
        p.file("ws/.gd.toml", &format!("timeout.shutdown = 1\n{WORKSPACE}"));
        p.has("agx", &["kext"]);
        std::fs::create_dir_all(p.state("agx")).unwrap();
        let mut bridge = hung(&p, "agx", on_term);
        let r = p.gd(&["close"]);
        // it is no more, saved or not
        assert!(bridge.try_wait().unwrap().is_some(), "{on_term}: {r:?}");
        assert!(!p.state("agx").join("endpoint").exists(), "{on_term}");
        match lost {
            None => assert_eq!(
                (r.code, &*r.out),
                (Some(0), "closed agx (saved)\n"),
                "{r:?}"
            ),
            Some(how) => assert!(
                r.code == Some(1) && r.out.is_empty() && r.err.contains(how),
                "{on_term}: {r:?}"
            ),
        }
    }
}

#[test]
fn a_bridge_that_hangs_is_listed() {
    let p = Place::new();
    p.bridge("agx", &["kext"], |_| Say::Never);
    std::fs::create_dir_all(p.state("old")).unwrap();
    let mut old = hung(&p, "old", "");
    let started = std::time::Instant::now();
    let r = p.gd(&["status", "-o", "jsonl"]);
    let _ = old.kill();
    let _ = old.wait();
    let mut rows: Vec<Json> = r
        .out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    rows.sort_by_key(|r| r["project"].is_null());
    let silent = "does not answer";
    assert_eq!(
        rows,
        [
            json!({"project": "old", "pid": old.id(), "doing": silent}),
            json!({"project": null, "pid": std::process::id(), "doing": silent, "gui": true}),
        ],
        "{r:?}"
    );
    let r = p.gd(&["ls", "-o", "ids", "--fields", "name"]);
    assert!(
        r.out == "kext\n" && r.err.contains("does not answer: no telling what is open"),
        "{r:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(60));
}

/// What `timeout 60 gd open` cuts short goes on, or the next one would
/// start over; what waits in the queue has nothing to lose.
#[test]
fn sigterm_leaves_an_import_and_an_analysis() {
    let running = |_, _: &Json| json!({"state": "running"});
    let (r, asked) = signalled(&["open", "fat", "--language", "x"], "import", TERM, running);
    assert!(
        asked.count("cancel") == 0
            && r.err.contains(
                "error: stopped by SIGTERM: the import of fat goes on in the bridge (job 7)\n"
            )
            && r.err.contains("/ws/fat` waits for it\n"),
        "{r:?}"
    );
    // A new copy is replaced whole: what was set in it is in a file.
    let (r, asked) = signalled(&["open", "--analyze"], "analyze", TERM, running);
    assert!(
        asked.count("cancel") == 0
            && r.err.contains("the analysis of kext goes on")
            && r.err.contains("tip: `gd open kext` waits for it\n"),
        "{r:?}"
    );
    let queued = |_, _: &Json| json!({"state": "queued"});
    for signal in [TERM, libc::SIGINT] {
        let (r, asked) = signalled(&["open", "--analyze"], "analyze", signal, queued);
        let says = "[gd] cancelling job 7 (analyze), which waits for job 3 (analyze): Stack 25%…\n";
        assert!(asked.count("cancel") == 1 && r.err.contains(says), "{r:?}");
    }
    // Ctrl-C ends it, and SIGTERM what leaves nothing.
    for (args, cmd, signal) in [
        (&["open", "--analyze"][..], "analyze", libc::SIGINT),
        (&["info"], "program_info", TERM),
    ] {
        let (r, asked) = signalled(args, cmd, signal, running);
        assert!(
            asked.count("cancel") == 1 && !r.err.contains("goes on"),
            "{r:?}"
        );
    }
}
