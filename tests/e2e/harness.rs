//! A subject's scratch workspace, running gd in it, and reading what it
//! prints.
//!
//! Nothing is shared with a developer's bridges or projects: every subject
//! has its own projects dir, bridge state and global config. Only the
//! compiled bridge is common to a run.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Condvar, Mutex, OnceLock};

use serde_json::Value as Json;

/// How many subjects run at once, each with a JVM of `HEAP`: together no
/// more than one bridge of the usual size and half again.
const AT_ONCE: usize = 3;
const HEAP: &str = "1G";

/// A subject of the tests: its workspace directory is `base/name`, which
/// also names its project.
#[derive(Clone, Copy)]
struct Subject {
    name: &'static str,
    base: &'static Path,
}

thread_local! {
    /// The one whose test runs on this thread.
    static HERE: Cell<Option<Subject>> = const { Cell::new(None) };
}

fn here() -> Subject {
    HERE.get().expect("a phase runs in subject()")
}

/// The subject's scratch directory.
pub fn base() -> &'static Path {
    here().base
}

/// Its project, named after the workspace directory.
pub fn project() -> &'static str {
    here().name
}

/// `PROJECT:program`, a name for it from any directory.
pub fn in_project(program: &str) -> String {
    format!("{}:{program}", project())
}

/// Its workspace directory.
pub fn ws() -> PathBuf {
    base().join(project())
}

/// The functions named, with their names.
macro_rules! phases {
    ($($phase:ident),* $(,)?) => {
        &[$((stringify!($phase), $phase as fn())),*]
    };
}

/// Run a subject's `phases` in order, in a workspace of its own with every
/// fixture, `open` imported first.
pub fn subject(name: &'static str, open: &[&str], phases: &[(&str, fn())]) {
    let run = run_dir();
    let _turn = Turn::take();
    let base = run.join(name);
    for d in ["projects", "state/gd", "xdg/gd", name] {
        std::fs::create_dir_all(base.join(d)).unwrap();
    }
    std::os::unix::fs::symlink(run.join("state/gd/cache"), base.join("state/gd/cache")).unwrap();
    // Rows the asserts parse; the piped default (compact) is tested where
    // it matters.
    std::fs::write(base.join("xdg/gd/config.toml"), "format = \"jsonl\"\n").unwrap();
    for f in std::fs::read_dir(fixtures()).unwrap().flatten() {
        std::fs::copy(f.path(), base.join(name).join(f.file_name())).unwrap();
    }
    HERE.set(Some(Subject {
        name,
        base: Box::leak(base.clone().into_boxed_path()),
    }));

    for file in open {
        gd_ok(&["open", file]);
    }
    let mut failed = Vec::new();
    for &(phase, run) in phases {
        let t = std::time::Instant::now();
        if std::panic::catch_unwind(run).is_err() {
            failed.push(phase);
        }
        eprintln!("── {name}, {phase}: {:.1} s", t.elapsed().as_secs_f64());
    }
    gd(&["close", "--no-save"]);
    assert!(failed.is_empty(), "{name}: failed in {failed:?}");
    let _ = std::fs::remove_dir_all(base);
}

/// One of the `AT_ONCE` places, given back when dropped.
struct Turn;

static TURNS: (Mutex<usize>, Condvar) = (Mutex::new(AT_ONCE), Condvar::new());

impl Turn {
    fn take() -> Self {
        let free = TURNS.0.lock().unwrap();
        *TURNS.1.wait_while(free, |n| *n == 0).unwrap() -= 1;
        Self
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        *TURNS.0.lock().unwrap() += 1;
        TURNS.1.notify_one();
    }
}

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The run's directory, with the bridge compiled in it: `gd doctor` must
/// pass (it panics, and doesn't skip, otherwise).
fn run_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        sweep();
        let dir = std::env::temp_dir().join(format!("gd-e2e-{}", std::process::id()));
        for d in ["projects", "state", "xdg/gd"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let out = command(&dir, &dir).arg("doctor").output().unwrap();
        assert!(
            out.status.success(),
            "e2e needs a working Ghidra: `gd doctor` failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        dir
    })
}

/// What runs before this one left, interrupted or failed: their bridges
/// stopped, their directories removed. One that still runs is left alone.
fn sweep() {
    for e in std::fs::read_dir(std::env::temp_dir()).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = name.strip_prefix("gd-e2e-") else {
            continue;
        };
        let pid = pid.split('-').next().unwrap_or_default();
        if pid.parse::<u32>().is_err() || Path::new("/proc").join(pid).exists() {
            continue;
        }
        for bridge in endpoints(&e.path()) {
            let text = std::fs::read_to_string(bridge).unwrap_or_default();
            let v: Json = serde_json::from_str(&text).unwrap_or_default();
            if let Some(pid) = v["pid"].as_u64() {
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            }
        }
        let _ = std::fs::remove_dir_all(e.path());
    }
}

/// The endpoint files of a run's bridges.
fn endpoints(run: &Path) -> Vec<PathBuf> {
    let dirs = |p: PathBuf| std::fs::read_dir(p).into_iter().flatten().flatten();
    dirs(run.to_path_buf())
        .flat_map(|subject| dirs(subject.path().join("state/gd/bridge")))
        .map(|b| b.path().join("endpoint"))
        .filter(|p| p.is_file())
        .collect()
}

/// The developer's Ghidra install (their settings, env and discovery),
/// pinned for the isolated runs.
fn toolchain() -> &'static [(String, String)] {
    static TC: OnceLock<Vec<(String, String)>> = OnceLock::new();
    TC.get_or_init(|| {
        let out = Command::new(env!("CARGO_BIN_EXE_gd"))
            .args(["cfg", "get", "install_dir"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("gd cfg get install_dir");
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !v.is_empty() {
            vec![("GHIDRA_INSTALL_DIR".into(), v)]
        } else {
            Vec::new()
        }
    })
}

/// gd in `dir` with the state, projects and global config of `base`.
fn command(base: &Path, dir: &Path) -> Command {
    scoped(Command::new(env!("CARGO_BIN_EXE_gd")), base, dir)
}

/// A Ghidra of the subject's own, by one of the install's `support/`
/// scripts.
pub fn ghidra(script: &str) -> Command {
    // The one gd works with, however it found it.
    let checks = rows(&gd_ok(&["doctor", "-o", "jsonl"]));
    let install = checks.iter().find(|r| r["check"] == "ghidra").unwrap();
    let detail = install["detail"].as_str().unwrap();
    let dir = detail.rsplit_once(" (").expect(detail).0;
    let path = Path::new(dir).join("support").join(script);
    scoped(Command::new(path), base(), base())
}

/// `cmd` in `dir` with `base` for all it keeps; no inherited
/// `GD_*`/`GHIDRA_*` settings.
fn scoped(mut cmd: Command, base: &Path, dir: &Path) -> Command {
    for (k, _) in std::env::vars().filter(|(k, _)| k.starts_with("GD_") || k.starts_with("GHIDRA_"))
    {
        cmd.env_remove(k);
    }
    cmd.current_dir(dir)
        .envs(toolchain().iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .env("GHIDRA_HEADLESS_MAXMEM", HEAP)
        .env("GD_PROJECTS_DIR", base.join("projects"))
        .env("XDG_STATE_HOME", base.join("state"))
        .env("XDG_CONFIG_HOME", base.join("xdg"));
    cmd
}

/// Start gd in `dir`.
pub fn spawn(dir: &Path, args: &[&str], env: &[(&str, &str)], stdin: Stdio) -> Child {
    command(base(), dir)
        .args(args)
        .envs(env.iter().copied())
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn gd {args:?}: {e}"))
}

/// Run gd to its end; `input` goes to stdin.
pub fn run(dir: &Path, args: &[&str], env: &[(&str, &str)], input: Option<&str>) -> Output {
    let stdin = if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let mut child = spawn(dir, args, env, stdin);
    if let Some(text) = input {
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

pub fn gd_in(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    run(dir, args, env, None)
}

/// gd in the workspace.
pub fn gd(args: &[&str]) -> Output {
    gd_in(&ws(), args, &[])
}

pub fn ok(args: &[&str], out: Output) -> String {
    assert!(
        out.status.success(),
        "gd {args:?} failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn gd_ok(args: &[&str]) -> String {
    ok(args, gd(args))
}

/// `args` on the program `db` (-d).
pub fn on(db: &str, args: &[&str]) -> String {
    gd_ok(&[args, &["-d", db]].concat())
}

/// A failing command's exit status and stderr.
pub fn gd_err(args: &[&str]) -> (Option<i32>, String) {
    let out = gd(args);
    assert!(
        !out.status.success(),
        "gd {args:?} must fail:\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// One JSON object: a mutation's or an object command's jsonl output.
pub fn json_obj(what: &str, out: &str) -> Json {
    let v: Json = serde_json::from_str(out.trim())
        .unwrap_or_else(|e| panic!("{what}: expected one JSON object ({e}): {out}"));
    assert!(v.is_object(), "{what}: expected a JSON object: {out}");
    v
}

/// A message's text (`{"ok":true,"msg":…}` in a data format).
pub fn msg(what: &str, out: &str) -> String {
    json_obj(what, out)["msg"]
        .as_str()
        .unwrap_or_else(|| panic!("{what}: no msg: {out}"))
        .to_string()
}

pub fn rows(out: &str) -> Vec<Json> {
    out.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

pub fn first_row(out: &str) -> Json {
    serde_json::from_str(out.lines().next().unwrap_or(""))
        .unwrap_or_else(|e| panic!("expected a jsonl row ({e}): {out}"))
}

/// The function a row names: its `function`, or the name in its `loc`
/// (rows leave out a `function` their `loc` names).
pub fn fname(r: &Json) -> &str {
    r["function"].as_str().unwrap_or_else(|| {
        let loc = r["loc"].as_str().unwrap_or_default();
        loc.split_once("+0x")
            .or_else(|| loc.split_once("-0x"))
            .map_or(loc, |(name, _)| name)
    })
}

pub fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap_or(0)
}

/// The marker string's address in `hello` and its file offset (ELF:
/// offset = address - image base). Matches before and after the patch of
/// its 'g'.
pub fn marker() -> (String, usize) {
    let out = gd_ok(&["str", "ls", "-f", "value~d-e2e-marker"]);
    let addr = first_row(&out)["address"]
        .as_str()
        .unwrap_or_else(|| panic!("marker string: {out}"))
        .to_string();
    let base = hex(
        json_obj("info", &gd_ok(&["info", "--fields", "imagebase"]))["imagebase"]
            .as_str()
            .unwrap_or("400000"),
    );
    (addr.clone(), (hex(&addr) - base) as usize)
}

/// The (one) live bridge's endpoint file.
pub fn endpoint_file() -> PathBuf {
    let root = base().join("state/gd/bridge");
    std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("read {}: {e}", root.display()))
        .flatten()
        .map(|e| e.path().join("endpoint"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("no endpoint file under {}", root.display()))
}

/// Until the bridge has `n` jobs.
pub fn wait_for_jobs(n: u64) {
    let t = std::time::Instant::now();
    loop {
        let j = json_obj("jobs", &gd_ok(&["raw", "jobs"]));
        if u64::from(j["active"].is_object()) + j["queued"].as_u64().unwrap() == n {
            return;
        }
        assert!(t.elapsed().as_secs() < 30, "{n} jobs in the bridge: {j}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Ctrl-C: gd cancels its job and exits as an interrupted command does,
/// signalled twice at once too (as `timeout` does).
pub fn interrupt(c: Child) {
    assert!(interrupted(c), "done before it was interrupted");
}

/// The same; false for one that was done before.
pub fn interrupted(c: Child) -> bool {
    let Some(err) = signalled(c, libc::SIGINT) else {
        return false;
    };
    assert!(err.contains("cancelled"), "interrupted: {err}");
    true
}

/// What a gd that gets `sig` twice at once says; None: it was done before.
pub fn signalled(c: Child, sig: i32) -> Option<String> {
    for _ in 0..2 {
        assert_eq!(unsafe { libc::kill(c.id() as i32, sig) }, 0);
    }
    let out = c.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        return None;
    }
    assert_eq!(out.status.code(), Some(130), "signal {sig}: {err}");
    Some(err)
}

/// The functions' addresses.
pub fn starts(db: &str) -> Vec<String> {
    rows(&on(db, &["fn", "ls"]))
        .iter()
        .map(|f| f["address"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// The names `args` lists.
pub fn names(db: &str, args: &[&str]) -> Vec<String> {
    rows(&on(db, args))
        .iter()
        .map(|f| f["name"].as_str().unwrap_or_default().to_string())
        .collect()
}
