use std::io::Read;
use std::process::Stdio;
use std::time::Instant;

use super::*;

const MOMENT: Duration = Duration::from_millis(50);
/// Longer than any of this takes.
const LONG: Duration = Duration::from_secs(20);

/// A process with `name` among its arguments, that waits until it is killed.
pub fn waits_as(name: &str) -> Child {
    runs(&mut shell("", &[name])).0
}

/// A shell that does `first`, says a line, the pid of what that started or
/// nothing, and waits until it is killed, or this process is gone, however
/// that ends: it reads from it (`<&3`, as what it starts can).
pub fn shell(first: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(format!("exec 3<&0; {first} echo $!; read x <&3"))
        .args(args);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    cmd
}

/// Start it, and what it says first. Only by then can its arguments be read:
/// it has them when it runs, a moment after it is there.
pub fn runs(shell: &mut Command) -> (Child, String) {
    let mut child = shell.spawn().unwrap();
    let said = says(&mut child);
    (child, said)
}

/// The next line it says, and nothing read past it.
fn says(child: &mut Child) -> String {
    let out = child.stdout.as_mut().unwrap();
    let (mut line, mut byte) = (String::new(), [0]);
    while out.read(&mut byte).unwrap() > 0 && byte != *b"\n" {
        line.push(byte[0].into());
    }
    line
}

/// The process whose pid a shell said.
fn said(pid: &str) -> Process {
    Process::open(pid.parse().unwrap()).unwrap().unwrap()
}

/// Ends a child also when an assertion fails.
pub struct Ends(pub Child);

impl Drop for Ends {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn within(time: Duration) -> Deadline {
    Deadline::after(Some(time))
}

#[test]
fn a_pid_is_a_process_or_none() {
    assert!(pid_alive(std::process::id()));
    for none in [0, i32::MAX as u32, u32::MAX] {
        assert!(!pid_alive(none), "{none}");
    }
    // a thread's id is a number of the same kind, and /proc has it
    std::thread::spawn(|| {
        // SAFETY: asks for a number.
        let id = unsafe { libc::gettid() } as u32;
        assert!(Path::new(&format!("/proc/{id}/cmdline")).exists());
        assert!(!pid_alive(id));
    })
    .join()
    .unwrap();
}

#[test]
fn a_zombie_is_gone() {
    let mut child = Command::new("true").spawn().unwrap();
    let p = Process::open(child.id()).unwrap().unwrap();
    assert!(p.gone_by(within(LONG)));
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
    assert!(stat.contains(") Z "), "nobody reaped it: {stat}");
    assert!(!pid_alive(child.id()) && p.arguments().is_empty());
    child.wait().unwrap();
    assert!(p.exited() && !pid_alive(child.id()));
}

#[test]
fn a_bridge_is_told_by_a_whole_argument() {
    assert!(!process_is_bridge(std::process::id()) && !process_is_bridge(0));
    for (name, is) in [
        (MAIN_CLASS, true),
        ("bridge.MainX", false),
        ("-Dmain=bridge.Main", false),
        ("run bridge.Main", false),
    ] {
        let p = Ends(waits_as(name));
        assert_eq!(process_is_bridge(p.0.id()), is, "{name}");
    }
}

#[test]
fn another_projects_bridge_is_not_this_ones() {
    let p = Ends(
        runs(&mut shell(
            "",
            &[MAIN_CLASS, "/state/bridge/0a1b", "/p/agx"],
        ))
        .0,
    );
    let of = |dir: &str| Bridge::of(Path::new(dir), p.0.id()).unwrap().is_some();
    assert!(of("/state/bridge/0a1b") && of("/link/bridge/0a1b"));
    assert!(!of("/state/bridge/0a1c") && !of("/p/agx") && !of("/"));
    let project = Bridge::open(p.0.id()).unwrap().unwrap().project();
    assert_eq!(project, Some("/p/agx".into()));
}

#[test]
fn a_wait_ends_with_its_grace() {
    let p = Ends(waits_as(MAIN_CLASS));
    let b = Bridge::open(p.0.id()).unwrap().unwrap();
    let t = Instant::now();
    assert!(!b.wait_gone(Some(Duration::ZERO)) && !b.wait_gone(Some(MOMENT)));
    assert!(t.elapsed() >= MOMENT && t.elapsed() < LONG);
    let id = p.0.id();
    let killer = std::thread::spawn(move || {
        std::thread::sleep(MOMENT);
        drop(p);
        id
    });
    assert!(b.wait_gone(None));
    assert!(!pid_alive(killer.join().unwrap()));
}

#[test]
fn a_bridge_is_asked_to_end() {
    let saves = "trap 'echo saved; exit 0' TERM;";
    let mut p = Ends(runs(&mut shell(saves, &[MAIN_CLASS])).0);
    let b = Bridge::open(p.0.id()).unwrap().unwrap();
    let input = p.0.stdin.take();
    if !b.terminate(Some(MOMENT)) {
        // asked just before it reads, a shell does it once that ends
        drop(input);
    }
    assert!(b.wait_gone(Some(LONG)));
    assert_eq!(says(&mut p.0), "saved");
    assert!(p.0.wait().unwrap().success());
    // it is no more: no other process with its pid is meant
    assert!(b.terminate(None) && b.kill());
}

/// Ignores SIGTERM, as does what it starts.
const STUBBORN: &str = "trap '' TERM; (read y <&3) &";

#[test]
fn one_that_does_not_end_is_killed_with_its_group() {
    let (child, decompiler) = runs(shell(STUBBORN, &[MAIN_CLASS]).process_group(0));
    let (p, decompiler) = (Ends(child), said(&decompiler));
    let b = Bridge::open(p.0.id()).unwrap().unwrap();
    assert!(!decompiler.exited());
    assert!(!b.terminate(Some(MOMENT)) && b.kill());
    assert!(decompiler.gone_by(within(LONG)));
}

#[test]
fn a_process_in_gds_group_is_killed_alone() {
    // were it the group, this test would not end
    let p = Ends(waits_as(MAIN_CLASS));
    assert!(Bridge::open(p.0.id()).unwrap().unwrap().kill());
}

#[test]
fn a_child_ends_with_all_it_started() {
    let mut jvm = Started::spawn(&mut shell(STUBBORN, &[])).unwrap();
    let (pid, decompiler) = (jvm.process.pid, said(&says(&mut jvm.child)));
    let t = Instant::now();
    let status = jvm.end_within(MOMENT).unwrap();
    assert!(t.elapsed() >= MOMENT && !status.success());
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "reaped");
    assert!(decompiler.gone_by(within(LONG)));
}

#[test]
fn what_a_dead_child_started_ends_too() {
    // it is gone by itself; what it left ends when asked, so that nobody
    // has to wait for the time to pass
    let leaves = "(trap 'exit 0' TERM; echo; read y <&3) & echo $!; exit 7;";
    let mut jvm = Started::spawn(&mut shell(leaves, &[])).unwrap();
    // both speak, in either order
    let pid = says(&mut jvm.child) + &says(&mut jvm.child);
    let decompiler = said(&pid);
    assert!(jvm.process.gone_by(within(LONG)) && !decompiler.exited());
    let t = Instant::now();
    assert_eq!(jvm.end_within(LONG).unwrap().code(), Some(7));
    assert!(decompiler.exited() && t.elapsed() < LONG);
}
