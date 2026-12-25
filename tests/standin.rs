//! gd on a stand-in for the bridge: a socket with the answers a test gives
//! it. What a real one can't be made to do when asked: a reply that never
//! comes, a failure in the middle, a process that won't end. No Ghidra.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value as Json, json};

/// A scratch directory: the workspace `ws` in it, of the project agx with
/// the program kext, and all that gd keeps.
struct Place(tempfile::TempDir);

const WORKSPACE: &str = "project = \"agx\"\n[db]\ndefault = \"kext\"\nkext = \"kext.bin\"\n";

impl Place {
    fn new() -> Self {
        // Ghidra takes no project below a folder that starts with a dot
        let dir = tempfile::Builder::new().prefix("gd").tempdir().unwrap();
        let place = Self(dir);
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
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// gd in the workspace.
    fn gd(&self, args: &[&str]) -> Said {
        Said::of(self.command(args).output().unwrap())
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

    /// A bridge of `project`, which has these programs: `answer` is what it
    /// says to each command, but for those that ask how it is.
    fn bridge(
        &self,
        project: &str,
        programs: &[&str],
        answer: impl Fn(&str) -> Say + Send + Sync + 'static,
    ) -> Asked {
        self.has(project, programs);
        let socket = self.at(format!("{project}.s"));
        let listener = UnixListener::bind(&socket).unwrap();
        let api = gd::proto::API_V;
        // a GUI's: any process can be one
        let endpoint =
            json!({"pid": std::process::id(), "api": api, "socket": socket, "gui": true});
        let file = self.state(project).join("endpoint");
        self.file(file, &endpoint.to_string());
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
                        log.0.lock().unwrap().push(cmd.to_string());
                        let mut reply = match (answer(cmd), cmd) {
                            (Say::Never, _) => continue,
                            (_, "ping") => {
                                json!({"ok": true, "data": {"api": api, "build": build}})
                            }
                            (_, "jobs") => json!({"ok": true, "data": {}}),
                            (Say::Data(d), _) => json!({"ok": true, "data": d}),
                            (Say::Fail(msg), _) => {
                                json!({"ok": false, "err": {"code": "internal", "msg": msg}})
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
        asked
    }
}

/// The commands a stand-in was asked.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<String>>>);

impl Asked {
    fn count(&self, cmd: &str) -> usize {
        let all = self.0.lock().unwrap();
        all.iter().filter(|c| *c == cmd).count()
    }
}

/// An answer of the stand-in's.
enum Say {
    Data(Json),
    Fail(&'static str),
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
    let cases: [(Answer, Answer, bool); 5] = [
        (none, || Say::Data(json!({"language": "x86"})), true),
        (set, || Say::Fail("no loader"), false),
        // replaced, and then something failed
        (none, || Say::Fail("cancelled"), true),
        (|| Say::Fail("no memory"), || Say::Fail("no memory"), true),
        // it goes on in the bridge
        (set, || Say::Never, true),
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
