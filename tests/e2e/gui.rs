//! A project open in another Ghidra that serves it to gd, as the GUI does
//! with gd's plugin. The GUI's part is a headless Ghidra's here
//! (`gui/Holder.java`): it opens the program, changes it, and runs the
//! class the plugin runs, from the jar `gd gui install` put there.

use std::io::{BufRead, BufReader, Lines, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

use crate::harness::*;

#[test]
fn gui() {
    subject("gui", &["hello"], phases![install, served, uninstall]);
}

/// The other Ghidra. It ends when dropped.
struct Holder {
    child: Child,
    to: ChildStdin,
    from: Lines<BufReader<ChildStdout>>,
}

impl Holder {
    fn start() -> Self {
        let log = std::fs::File::create(base().join("holder.log")).unwrap();
        let mut cmd = ghidra("analyzeHeadless");
        cmd.arg(base().join("projects"))
            .arg(project())
            .arg("-scriptPath")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/e2e/gui"))
            .args(["-preScript", "Holder.java"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log);
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut child = cmd.spawn().unwrap();
        let mut holder = Self {
            to: child.stdin.take().unwrap(),
            from: BufReader::new(child.stdout.take().unwrap()).lines(),
            child,
        };
        assert_eq!(holder.said(), "ready");
        holder
    }

    fn said(&mut self) -> String {
        let mut all = Vec::new();
        for line in self.from.by_ref().map_while(Result::ok) {
            if let Some(said) = line.strip_prefix("holder: ") {
                return said.to_string();
            }
            all.push(line);
        }
        panic!("the holder ended: {}", all.join("\n"));
    }

    fn ask(&mut self, line: &str) -> String {
        writeln!(self.to, "{line}").unwrap();
        self.said()
    }

    fn tell(&mut self, line: &str) {
        assert_eq!(self.ask(line), "done", "{line}");
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = writeln!(self.to, "quit");
        for _ in 0..200 {
            if self.child.try_wait().is_ok_and(|s| s.is_some()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        // SAFETY: the group of a child that is not reaped yet.
        unsafe { libc::killpg(self.child.id() as i32, libc::SIGKILL) };
        let _ = self.child.wait();
    }
}

/// Where the plugin is, as `gd gui install` says.
fn plugin() -> PathBuf {
    let said = msg("install", &gd_ok(&["gui", "install"]));
    let dir = said.strip_prefix("installed ").unwrap();
    let dir = dir.split_once(": from its next start").expect(&said).0;
    match dir.strip_prefix("~/") {
        Some(below) => std::env::home_dir().unwrap().join(below),
        None => dir.into(),
    }
}

fn doctor() -> String {
    gd_ok(&["doctor", "-o", "compact"])
        .lines()
        .find(|l| l.contains("gui plugin"))
        .expect("doctor's row")
        .to_string()
}

fn install() {
    let row = doctor();
    assert!(row.contains("not installed: `gd gui install`"), "{row}");
    let dir = plugin();
    assert!(dir.starts_with(base()), "{}", dir.display());
    for f in ["gd.properties", "Module.manifest", "lib/gd.jar"] {
        assert!(dir.join(f).is_file(), "{f}");
    }
    assert!(!doctor().contains("another gd's"));
    // Over its own; never over another module of that name.
    assert_eq!(plugin(), dir);
    let properties = dir.join("gd.properties");
    let ours = std::fs::read_to_string(&properties).unwrap();
    std::fs::write(&properties, ours.replace("build=", "build=0")).unwrap();
    let row = doctor();
    assert!(row.contains("is another gd's: `gd gui install`"), "{row}");
    std::fs::write(&properties, "name=gd\n").unwrap();
    let (_, err) = gd_err(&["gui", "install"]);
    assert!(err.contains("is not gd's"), "{err}");
    std::fs::write(&properties, ours).unwrap();
}

fn served() {
    let main = first_row(&gd_ok(&["sym", "ls", "-f", "name=main"]))["address"]
        .as_str()
        .unwrap()
        .to_string();
    gd_ok(&["close"]);
    let mut h = Holder::start();
    h.tell("open hello");

    // Without the plugin: locked, and left alone.
    let (_, err) = gd_err(&["fn", "ls"]);
    assert!(err.contains("is locked by pid"), "{err}");

    h.tell("serve");
    let status = first_row(&gd_ok(&["status"]));
    assert_eq!(status["gui"], true, "{status}");
    assert_eq!(status["program"], "hello", "{status}");
    let pid = status["pid"].as_u64().unwrap();
    live(&mut h, &main);
    refused(&mut h, pid);
    alone(&mut h, &main);
    outdated(&mut h);

    // Closed there: gd starts a bridge of its own again.
    h.tell("stop");
    drop(h);
    assert_eq!(first_row(&gd_ok(&["info"]))["program"], "hello");
    let status = first_row(&gd_ok(&["status"]));
    assert!(status["gui"].is_null() && status["pid"] != pid, "{status}");
}

/// One program for both, and one history.
fn live(h: &mut Holder, main: &str) {
    assert!(gd_ok(&["dec", "main"]).contains("main"));
    gd_ok(&["sym", "rename", "main", "by_gd"]);
    assert_eq!(h.ask(&format!("name {main}")), "by_gd");
    h.tell(&format!("rename {main} by_holder"));
    assert!(gd_ok(&["dec", "by_holder"]).contains("by_holder"));

    // Undo takes back the last write, whoever made it, once Ghidra has no
    // transaction open.
    h.tell("begin");
    let (_, err) = gd_err(&["undo"]);
    assert!(
        err.contains("Ghidra is changing the program: holder's work"),
        "{err}"
    );
    h.tell("end");
    let undone = gd_ok(&["undo", "-n", "2"]);
    assert!(undone.contains("holder's rename"), "{undone}");
    assert_eq!(h.ask(&format!("name {main}")), "main");
    assert!(gd_ok(&["dec", "main"]).contains("main"));

    gd_ok(&["cmt", "set", "main", "from gd"]);
    assert_eq!(h.ask("changed"), "true", "no write is saved unasked");
    gd_ok(&["save"]);
    assert_eq!(h.ask("changed"), "false");

    // An analysis is not a save when the holder has work in the program.
    gd_ok(&["open", "hello", "--analyze"]);
    assert_eq!(h.ask("changed"), "true");
    gd_ok(&["save"]);
}

/// What would take the project or the program from under the holder.
fn refused(h: &mut Holder, pid: u64) {
    let whole = format!("is open in Ghidra's GUI (pid {pid}), which gd does not stop");
    for args in [
        &["close"][..],
        &["close", "--no-save"],
        &["proj", "rm", project()],
        &["proj", "rm", project(), "--force"],
        &["raw", "shutdown"],
    ] {
        let (code, err) = gd_err(args);
        assert_eq!(code, Some(1), "{args:?}: {err}");
        let said = if args[0] == "raw" {
            "is open in Ghidra's GUI, which gd does not stop"
        } else {
            &whole
        };
        assert!(err.contains(said), "{args:?}: {err}");
    }
    // It holds a comment: that is not what keeps it.
    for args in [
        &["rm", "hello"][..],
        &["rm", "hello", "--force"],
        &["open", "hello", "--fresh"],
    ] {
        let (_, err) = gd_err(args);
        assert!(
            err.contains("hello is open in Ghidra's GUI") && err.contains("close it there first"),
            "{args:?}: {err}"
        );
    }
    gd_ok(&["doctor", "--clear-stale"]);
    assert_eq!(h.ask("changed"), "false", "the holder lives");
    assert_eq!(first_row(&gd_ok(&["status"]))["pid"], pid);
}

/// Programs the holder doesn't show are gd's to open, and its writes stay.
fn alone(h: &mut Holder, main: &str) {
    h.tell("release");
    gd_ok(&["sym", "rename", "main", "kept"]);
    h.tell("open hello");
    assert_eq!(h.ask(&format!("name {main}")), "kept");
    gd_ok(&["undo"]);
    gd_ok(&["save"]);

    // Closed while gd writes: that stays through what gd is asked next.
    let write = "Thread.sleep(3000); func(\"main\").setComment(\"late\")";
    let late = spawn(&ws(), &["java", write], &[], Stdio::null());
    std::thread::sleep(std::time::Duration::from_secs(1));
    h.tell("release");
    ok(&["java", write], late.wait_with_output().unwrap());
    for _ in 0..2 {
        assert!(gd_ok(&["dec", "main"]).contains("main"));
    }
    h.tell("open hello");
    assert!(gd_ok(&["cmt", "ls", "late"]).contains("main"));
    gd_ok(&["undo"]);
    gd_ok(&["save"]);
    gd_ok(&["open", "shapes", "--no-analyze"]);
    gd_ok(&["rm", "shapes"]);
}

/// A plugin of another build is an error, not a bridge to replace.
fn outdated(h: &mut Holder) {
    let properties = plugin().join("gd.properties");
    let ours = std::fs::read_to_string(&properties).unwrap();
    h.tell("stop");
    std::fs::write(&properties, ours.replace("build=", "build=0")).unwrap();
    h.tell("serve");
    for args in [&["fn", "ls"][..], &["info"]] {
        let (_, err) = gd_err(args);
        assert!(
            err.contains("the plugin in Ghidra's GUI") && err.contains("tip: `gd gui install"),
            "{args:?}: {err}"
        );
    }
    let (_, err) = gd_err(&["close"]);
    assert!(err.contains("which gd does not stop"), "{err}");
    assert_eq!(h.ask("changed"), "false");
    h.tell("stop");
    std::fs::write(&properties, ours).unwrap();
    h.tell("serve");
    gd_ok(&["info"]);
}

fn uninstall() {
    let dir = plugin();
    // The plugin is on a bridge's class path, so a start with it has a
    // class search of its own; the one without it stays.
    gd(&["close"]);
    gd_ok(&["info"]);
    gd_ok(&["close"]);
    std::fs::write(dir.join("notes"), "").unwrap();
    let (_, err) = gd_err(&["gui", "uninstall"]);
    assert!(err.contains("not gd's"), "{err}");
    assert!(dir.join("notes").exists() && !dir.join("lib").exists());
    std::fs::remove_file(dir.join("notes")).unwrap();
    let out = gd_ok(&["gui", "uninstall"]);
    assert!(out.contains("not installed"), "{out}");
    gd_ok(&["gui", "install"]);
    // one of its files gone already
    std::fs::remove_file(dir.join("lib/gd.jar")).unwrap();
    let out = gd_ok(&["gui", "uninstall"]);
    assert!(out.contains("removed "), "{out}");
    assert!(!dir.exists());
    gd_ok(&["info"]);
    let log = std::fs::read_to_string(endpoint_file().with_file_name("bridge.log")).unwrap();
    assert!(!log.contains("Searching for classes"), "again:\n{log}");
}
