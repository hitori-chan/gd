//! gd on a stand-in for the bridge: a socket with the answers a test gives
//! it. What a real one can't be made to do when asked: a reply that never
//! comes, a failure in the middle, a process that won't end. No Ghidra.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

/// A scratch directory: the workspace `ws` in it, of the project agx with
/// the program kext, and all that gd keeps.
struct Place(Arc<tempfile::TempDir>);

const TERM: i32 = libc::SIGTERM;

const WORKSPACE: &str = "project = \"agx\"\n[db]\ndefault = \"kext\"\nkext = \"kext.bin\"\n";

impl Place {
    fn new() -> Self {
        // Ghidra takes no project below a folder that starts with a dot
        let dir = tempfile::Builder::new().prefix("gd").tempdir().unwrap();
        let place = Self(Arc::new(dir));
        place.file("ws/.gd.toml", WORKSPACE);
        place.file("ws/kext.bin", "just bytes");
        place
    }

    fn at(&self, path: impl AsRef<Path>) -> PathBuf {
        self.0.path().join(path)
    }

    fn file(&self, path: impl AsRef<Path>, text: &str) {
        let path = self.at(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gd"));
        cmd.args(args)
            .current_dir(self.at("ws"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.at("home"))
            .env("XDG_STATE_HOME", self.at("state"))
            .env("XDG_CONFIG_HOME", self.at("config"))
            .env("GD_PROJECTS_DIR", self.at("projects"))
            // the machine's own is never started
            .env("GD_INSTALL_DIR", self.at("no-ghidra"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// gd in the workspace.
    fn gd(&self, args: &[&str]) -> Said {
        self.gd_in("ws", args)
    }

    fn gd_in(&self, dir: &str, args: &[&str]) -> Said {
        let mut cmd = self.command(args);
        Said::of(cmd.current_dir(self.at(dir)).output().unwrap())
    }

    /// gd in the workspace, and `then` once it has said something.
    fn gd_says(&self, args: &[&str], then: impl FnOnce()) -> Said {
        let mut child = self.command(args).spawn().unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut said = String::new();
        stderr.read_line(&mut said).unwrap();
        then();
        stderr.read_to_string(&mut said).unwrap();
        let mut r = Said::of(child.wait_with_output().unwrap());
        r.err = said;
        r
    }

    /// Where gd looks for the bridge of `project`.
    fn state(&self, project: &str) -> PathBuf {
        let path = self.at("projects").join(project);
        let dir = gd::bridge::state_dir(&path).unwrap();
        self.at("state/gd/bridge").join(dir.file_name().unwrap())
    }

    /// `project`, with these programs, as Ghidra leaves its files.
    fn has(&self, project: &str, programs: &[&str]) {
        self.file(format!("projects/{project}.gpr"), "");
        let rep = self.at(format!("projects/{project}.rep/idata"));
        std::fs::create_dir_all(rep).unwrap();
        for (i, name) in programs.iter().enumerate() {
            let state: String = [
                ("NAME", *name),
                ("PARENT", "/"),
                ("CONTENT_TYPE", "Program"),
            ]
            .iter()
            .map(|(k, v)| format!("<STATE NAME=\"{k}\" TYPE=\"string\" VALUE=\"{v}\" />\n"))
            .collect();
            let file = format!("projects/{project}.rep/idata/00/{i:08}.prp");
            self.file(file, &state);
        }
    }

    fn publish(&self, project: &str, endpoint: &Json) {
        self.file(self.state(project).join("endpoint"), &endpoint.to_string());
    }

    /// A bridge of `project`, which has these programs: `answer` is what it
    /// says to each command, but for those that ask how it is.
    fn bridge(
        &self,
        project: &str,
        programs: &[&str],
        answer: impl Fn(&str) -> Say + Send + Sync + 'static,
    ) -> Asked {
        self.bridge_by(project, programs, move |cmd, _| answer(cmd))
    }

    /// One whose answers go by the whole request too.
    fn bridge_by(
        &self,
        project: &str,
        programs: &[&str],
        answer: impl Fn(&str, &Json) -> Say + Send + Sync + 'static,
    ) -> Asked {
        self.has(project, programs);
        let (mut endpoint, asked) = self.listen(project, answer);
        // a GUI's: any process can be one
        endpoint["gui"] = json!(true);
        self.publish(project, &endpoint);
        asked
    }

    /// The stand-in alone: its endpoint, for whoever is to find it.
    fn listen(
        &self,
        project: &str,
        answer: impl Fn(&str, &Json) -> Say + Send + Sync + 'static,
    ) -> (Json, Asked) {
        let socket = self.at(format!("{project}.s"));
        let listener = UnixListener::bind(&socket).unwrap();
        let api = gd::proto::API_V;
        let endpoint = json!({"pid": std::process::id(), "api": api, "socket": socket});
        let (answer, asked) = (Arc::new(answer), Asked::default());
        let log = asked.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let (answer, log) = (answer.clone(), log.clone());
                std::thread::spawn(move || {
                    for line in BufReader::new(&client).lines().map_while(Result::ok) {
                        let request: Json = serde_json::from_str(&line).unwrap();
                        let build = gd::bridge::source_build_id();
                        let cmd = request["cmd"].as_str().unwrap();
                        log.0.lock().unwrap().push(request.clone());
                        let mut reply = match (answer(cmd, &request), cmd) {
                            (Say::Never, _) => continue,
                            (_, "ping") => {
                                json!({"ok": true, "data": {"api": api, "build": build}})
                            }
                            (Say::Data(d), _) => json!({"ok": true, "data": d}),
                            (Say::Fail(msg), _) => {
                                json!({"ok": false, "err": {"code": "internal", "msg": msg}})
                            }
                            (Say::No(code, msg), _) => {
                                json!({"ok": false, "err": {"code": code, "msg": msg}})
                            }
                        };
                        reply["id"] = request["id"].clone();
                        if (&client)
                            .write_all(format!("{reply}\n").as_bytes())
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        (endpoint, asked)
    }
}

fn sha256(bytes: &[u8]) -> String {
    gd::bridge::hex_of(Sha256::digest(bytes))
}

/// The programs of a stand-in that imports, each by the hash of its file.
type Programs = Arc<Mutex<BTreeMap<String, Option<String>>>>;

impl Place {
    /// A bridge that imports, one file at a time. `instead`: what comes in
    /// place of the reply; an error, in place of the import too.
    fn importer(
        &self,
        project: &str,
        has: &[(&str, Option<&str>)],
        instead: impl Fn() -> Option<Say> + Send + Sync + 'static,
    ) -> (Asked, Programs) {
        let names: Vec<&str> = has.iter().map(|h| h.0).collect();
        let of = |(name, bytes): &(&str, Option<&str>)| {
            (name.to_string(), bytes.map(|b| sha256(b.as_bytes())))
        };
        let programs: Programs = Arc::new(Mutex::new(has.iter().map(of).collect()));
        let (all, root) = (programs.clone(), Arc::downgrade(&self.0));
        let its = project.to_string();
        let asked = self.bridge_by(project, &names, move |cmd, r| {
            let mut all = all.lock().unwrap();
            let (args, of) = (&r["args"], r["prog"].as_str().unwrap_or_default());
            match cmd {
                "program_info" => Say::Data(json!({
                    "language": "x86", "state": "1", "sha256": all.get(of).cloned().flatten(),
                })),
                "import" => {
                    let name = args["program"].as_str().unwrap();
                    if all.contains_key(name) && args["replace"] != true {
                        return Say::No("bad_args", "program already exists");
                    }
                    let bytes = std::fs::read(args["path"].as_str().unwrap()).unwrap();
                    let instead = instead();
                    if let Some(Say::Fail(_)) = instead {
                        return instead.unwrap();
                    }
                    // as long as an import takes
                    std::thread::sleep(Duration::from_millis(300));
                    all.insert(name.to_string(), Some(sha256(&bytes)));
                    let names: Vec<&str> = all.keys().map(String::as_str).collect();
                    Place(root.upgrade().unwrap()).has(&its, &names);
                    instead.unwrap_or(Say::Data(json!({"language": "x86"})))
                }
                _ => Say::Data(json!({"rows": []})),
            }
        });
        (asked, programs)
    }
}

/// The requests a stand-in got.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<Json>>>);

impl Asked {
    /// What `cmd` was sent with, each time.
    fn args(&self, cmd: &str) -> Vec<Json> {
        let all = self.0.lock().unwrap();
        let of = all.iter().filter(|r| r["cmd"] == cmd);
        of.map(|r| r["args"].clone()).collect()
    }

    fn count(&self, cmd: &str) -> usize {
        self.args(cmd).len()
    }
}

/// An answer of the stand-in's.
enum Say {
    Data(Json),
    Fail(&'static str),
    /// An error, by its code.
    No(&'static str, &'static str),
    /// Nothing, however long one waits.
    Never,
}

/// What gd printed, and its exit status.
#[derive(Debug)]
struct Said {
    code: Option<i32>,
    out: String,
    err: String,
}

impl Said {
    fn of(o: Output) -> Self {
        Self {
            code: o.status.code(),
            out: String::from_utf8(o.stdout).unwrap(),
            err: String::from_utf8(o.stderr).unwrap(),
        }
    }
}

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

#[test]
fn nobody_reading_stderr_ends_nothing() {
    let p = Place::new();
    p.file("ws/tool", "");
    p.bridge("agx", &["tool"], |_| Say::Data(json!({"language": "x86"})));
    let open = |stderr: std::io::PipeWriter| p.command(&["open", "tool"]).stderr(stderr).output();
    let (read, write) = std::io::pipe().unwrap();
    drop(read);
    // a note, which is about the alias
    let r = Said::of(open(write).unwrap());
    assert_eq!((r.code, &*r.out), (Some(0), "opened tool: x86\n"));
    let r = p.gd(&["ls", "-o", "ids", "--fields", "name"]);
    assert_eq!(r.out, "kext\ntool\n", "{r:?}");
}

#[test]
fn another_projects_program_is_named_with_it() {
    let p = Place::new();
    p.bridge("old", &["kext"], |cmd| match cmd {
        "annotations" => Say::Data(json!({"rows": [["sym", "rename", "0x1000", "mine"]]})),
        _ => Say::Data(json!({})),
    });
    // the workspace has a kext of its own, which the tips aren't about
    let r = p.gd(&["rm", "old:kext"]);
    assert!(
        r.code == Some(1)
            && r.err.contains("error: old:kext holds 1 setting:")
            && r.err
                .contains("`gd -d old:kext export --out FILE` keeps them")
            && r.err.contains("`gd rm old:kext --force` deletes it"),
        "{r:?}"
    );
    let r = p.gd(&["rm", "old:kext", "--force"]);
    assert_eq!(r.out, "deleted old:kext\n", "{r:?}");
}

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
fn a_batch_runs_whole_with_no_reader() {
    let p = Place::new();
    let asked = p.bridge("agx", &["kext"], |_| Say::Data(json!({})));
    let set: String = (0..5).map(|i| format!("fn noret 0x{i}000\n")).collect();
    p.file("ws/set.gd", &set);
    let (read, write) = std::io::pipe().unwrap();
    drop(read);
    let r = Said::of(
        p.command(&["batch", "set.gd"])
            .stdout(write)
            .output()
            .unwrap(),
    );
    assert_eq!(r.code, Some(0), "{r:?}");
    assert_eq!(asked.count("function_noret"), 5, "{:?}", asked.0);
}

#[test]
fn a_batchs_lines_drive_no_terminal() {
    let p = Place::new();
    p.bridge("agx", &["kext"], |_| Say::Data(json!({})));
    p.file("ws/lines", "cmt set 0x1000 '\x1b]0;mine\x07'");
    let r = p.gd(&["batch", "lines"]);
    assert!(
        r.out.starts_with("# cmt set 0x1000 '\\x1b]0;mine\\x07'\n"),
        "{r:?}"
    );
}

#[test]
fn a_lines_options_are_its_own() {
    let p = Place::new();
    p.bridge("agx", &["kext"], |cmd| match cmd {
        "save" => {
            std::thread::sleep(Duration::from_millis(1500));
            Say::Data(json!({}))
        }
        _ => Say::Data(json!({"language": "x86", "notes": ["one"]})),
    });
    for (lines, notes) in [
        ("info -q\ninfo", 1),
        ("info\ninfo -q", 1),
        ("info\ninfo", 2),
    ] {
        p.file("ws/lines", lines);
        let r = p.gd(&["batch", "lines"]);
        assert_eq!(r.err, "[gd] one\n".repeat(notes), "{lines}: {r:?}");
    }
    // the save takes longer than the line before it may
    p.file("ws/lines", "info --timeout 1\nsave");
    let r = p.gd(&["batch", "lines"]);
    assert_eq!(r.code, Some(0), "{r:?}");
    p.file("ws/lines", "info\nsave --timeout 1");
    let r = p.gd(&["batch", "lines"]);
    assert!(r.err.contains("line 2: no reply in 1s"), "{r:?}");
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

/// What `diff prog` asks of a program with one function `f`.
fn one_function() -> Json {
    json!({
        "program": "kext", "sha256": "ab", "base": "0x0", "prefix": "",
        "functions": [{"at": 16, "name": "f"}],
        "data": [], "pointers": "", "vtables": [], "imports": [],
    })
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

#[test]
fn diff_data_has_another_side() {
    let p = Place::new();
    p.bridge("agx", &["kext"], |_| Say::Data(json!({})));
    for how in [&[][..], &["--as", "ptr"]] {
        let r = p.gd(&[&["diff", "data", "ops", "0x40"], how].concat());
        assert!(
            r.code == Some(2) && r.err.contains("needs --vs OTHER or --vs-addr ADDR"),
            "{how:?}: {r:?}"
        );
    }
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

/// `ws/fat`, of an x86-64 and an arm64 part.
fn fat(p: &Place) {
    let mut fat = Vec::new();
    let arm64 = [0x0100_000c_u32, 0, 0x8000, 0x100, 14];
    let x86_64 = [0x0100_0007_u32, 3, 0x4000, 0x100, 14];
    for v in [0xcafe_babe_u32, 2].iter().chain(&x86_64).chain(&arm64) {
        fat.extend(v.to_be_bytes());
    }
    fat.resize(0x8100, 0);
    std::fs::write(p.at("ws/fat"), fat).unwrap();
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

/// How `gd ARGS` ends on `signal`, sent twice at once, as `timeout` does,
/// while the bridge is at its `cmd` as `job` says after so many looks.
fn signalled(
    args: &[&str],
    cmd: &'static str,
    signal: i32,
    job: impl Fn(usize, &Json) -> Json + Send + Sync + 'static,
) -> (Said, Asked) {
    let p = Place::new();
    fat(&p);
    let (looks, asks) = (AtomicUsize::new(0), Arc::new(Mutex::new(None::<Json>)));
    let (asks_too, cancelled) = (asks.clone(), Arc::new(Mutex::new(false)));
    let asked = p.bridge_by("agx", &["kext"], move |c, r| match c {
        _ if c == cmd => {
            *asks.lock().unwrap() = Some(r.clone());
            while !*cancelled.lock().unwrap() {
                std::thread::sleep(Duration::from_millis(5));
            }
            Say::No("cancelled", "job 7 cancelled")
        }
        "cancel" => {
            *cancelled.lock().unwrap() = true;
            Say::Data(json!({}))
        }
        "jobs" => {
            let Some(r) = asks.lock().unwrap().clone() else {
                return Say::Data(json!({}));
            };
            let mut mine = job(looks.fetch_add(1, Ordering::Relaxed), &r["args"]);
            (mine["id"], mine["cmd"], mine["from"]) = (json!(7), json!(cmd), r["from"].clone());
            if mine["state"] == "queued" {
                let ahead = json!({"id": 3, "cmd": "analyze", "state": "running",
                    "message": "Stack", "progress": 1, "maximum": 4});
                return Say::Data(json!({"active": ahead, "queue": [mine]}));
            }
            Say::Data(json!({"active": mine}))
        }
        _ => Say::Data(json!({"language": "x86"})),
    });
    let child = p.command(args).spawn().unwrap();
    while asks_too.lock().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(5));
    }
    for _ in 0..2 {
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
    }
    let said = Said::of(child.wait_with_output().unwrap());
    assert_eq!(said.code, Some(130), "{said:?}");
    (said, asked)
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
