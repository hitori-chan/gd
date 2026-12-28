//! gd on a stand-in for the bridge: a socket with the answers a test gives
//! it. What a real one can't be made to do when asked: a reply that never
//! comes, a failure in the middle, a process that won't end. No Ghidra.

mod bridges;
mod files;
mod projects;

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

/// What `diff prog` asks of a program with one function `f`.
fn one_function() -> Json {
    json!({
        "program": "kext", "sha256": "ab", "base": "0x0", "prefix": "",
        "functions": [{"at": 16, "name": "f"}],
        "data": [], "pointers": "", "vtables": [], "imports": [],
    })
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
