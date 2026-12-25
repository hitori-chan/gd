use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::time::Instant;

use serde_json::json;
use tempfile::TempDir;

use super::super::MAIN_CLASS;
use super::super::process::tests::{Ends, runs, shell};
use super::*;

const MOMENT: Duration = Duration::from_millis(50);
/// Longer than any of this takes.
const LONG: Duration = Duration::from_secs(20);

/// A project as Ghidra leaves it when it dies, and its state.
struct Fixture {
    _tmp: TempDir,
    projects: PathBuf,
    project: PathBuf,
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let (projects, dir) = (tmp.path().join("p"), tmp.path().join("state/0a1b"));
        std::fs::create_dir_all(&projects).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let f = Self {
            project: projects.join("agx"),
            _tmp: tmp,
            projects,
            dir,
        };
        std::fs::write(f.projects.join("agx.gpr"), "").unwrap();
        for lock in f.locks() {
            std::fs::write(lock, CHANNEL).unwrap();
        }
        f
    }

    fn locks(&self) -> Vec<PathBuf> {
        lock_files(&self.project).into()
    }

    /// The files a bridge makes in its state directory.
    fn publish(&self, pid: u32, gui: bool) -> Vec<PathBuf> {
        let socket = self.projects.join("sock");
        let ef = json!({"pid": pid, "api": 11, "socket": socket, "gui": gui});
        let files = vec![
            endpoint_path(&self.dir),
            socket,
            self.dir.join("bridge.sock"),
        ];
        for f in &files {
            std::fs::write(f, ef.to_string()).unwrap();
        }
        files
    }

    /// A process that holds the project's lock as Ghidra does.
    fn opened(&self, args: &[&str]) -> Ends {
        // Closing any descriptor of it ends the lock. So the process has one,
        // and that out of the way of the shell's own.
        // SAFETY: the new descriptor is checked, and nobody else's.
        let file = unsafe {
            let low = File::options().write(true).open(&self.locks()[1]).unwrap();
            let fd = libc::fcntl(low.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100);
            assert!(fd >= 100);
            OwnedFd::from_raw_fd(fd)
        };
        let mut cmd = shell("", args);
        // SAFETY: two system calls, on a descriptor that is open there too.
        unsafe {
            cmd.pre_exec(move || {
                let (fd, lock) = (file.as_raw_fd(), whole_file());
                if libc::fcntl(fd, libc::F_SETLK, &raw const lock) != 0
                    || libc::fcntl(fd, libc::F_SETFD, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ends(runs(&mut cmd).0)
    }
}

/// What Ghidra writes into `NAME.lock`, by how it locks.
const CHANNEL: &str = "<META>\\ Supports\\ File\\ Channel\\ Locking=Channel Lock\nUsername=u\n";
const FILE: &str = "<META>\\ Supports\\ File\\ Channel\\ Locking=File Lock\nUsername=u\n";

fn there(files: &[PathBuf]) -> usize {
    files.iter().filter(|f| f.exists()).count()
}

// ── the startup lock ──

#[test]
fn one_starts_the_others_wait() {
    let f = Fixture::new();
    let held = startup_lock(&f.dir, LONG).unwrap().unwrap();
    let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&f.dir), mode(&starting_path(&f.dir))), (0o700, 0o600));
    let t = Instant::now();
    assert!(startup_lock(&f.dir, MOMENT).unwrap().is_none());
    assert!(t.elapsed() >= MOMENT && t.elapsed() < LONG);
    std::thread::scope(|s| {
        let waiter = s.spawn(|| startup_lock(&f.dir, LONG).unwrap());
        std::thread::sleep(MOMENT);
        assert!(!waiter.is_finished());
        drop(held);
        assert!(waiter.join().unwrap().is_some());
    });
    // let go of, and the file stays
    assert!(starting_path(&f.dir).exists());
    assert!(startup_lock(&f.dir, LONG).unwrap().is_some());
}

#[test]
fn a_lock_on_a_deleted_file_is_none() {
    let f = Fixture::new();
    let held = startup_lock(&f.dir, LONG).unwrap().unwrap();
    std::thread::scope(|s| {
        let waiter = s.spawn(|| startup_lock(&f.dir, LONG).unwrap().unwrap());
        std::thread::sleep(MOMENT);
        // `gd proj rm`, by the one that holds it
        std::fs::remove_dir_all(&f.dir).unwrap();
        drop(held);
        let file = waiter.join().unwrap();
        assert!(is_at(&file, &starting_path(&f.dir)).unwrap());
        assert!(startup_lock(&f.dir, Duration::ZERO).unwrap().is_none());
    });
}

// ── Ghidra's lock ──

#[test]
fn the_kernel_knows_who_has_a_project() {
    let f = Fixture::new();
    // files alone say nothing, whatever their age
    assert_eq!(project_lock_holder(&f.project), None);
    assert_eq!(project_lock_holder(&f.projects.join("none")), None);
    let mut ghidra = f.opened(&[]);
    assert_eq!(project_lock_holder(&f.project), Some(ghidra.0.id()));
    assert!(find_stale_locks(&f.projects).is_empty());
    assert!(clear_stale_locks(&f.projects).is_empty());
    assert_eq!(there(&f.locks()), 2);
    ghidra.0.kill().unwrap();
    ghidra.0.wait().unwrap();
    assert_eq!(project_lock_holder(&f.project), None);
    assert_eq!(there(&f.locks()), 2, "asking deletes nothing");
}

#[test]
fn a_holder_without_a_pid_is_one() {
    let f = Fixture::new();
    let file = OpenOptions::new().write(true).open(&f.locks()[1]).unwrap();
    // the kernel names nobody for a lock of an open file, as for a process
    // of another container
    let lock = whole_file();
    // SAFETY: reads the flock it is given.
    let r = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &raw const lock) };
    assert_eq!(r, 0);
    assert_eq!(project_lock_holder(&f.project), Some(0));
    assert!(!holder_name(0).contains("pid") && holder_name(7) == "pid 7");
    assert!(unlock(&f.project).unwrap().is_empty());
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!(there(&f.locks()), 2);
}

#[test]
fn stale_locks_are_the_projects_that_nobody_has() {
    let f = Fixture::new();
    // not Ghidra's, and one nothing can be told of
    let others = [f.projects.join("Cargo.lock"), f.projects.join("nfs.lock")];
    std::fs::write(&others[0], "").unwrap();
    std::fs::write(&others[1], FILE).unwrap();
    std::fs::write(f.projects.join("nfs.gpr"), "").unwrap();
    std::fs::write(f.projects.join("free.gpr"), "").unwrap();
    assert_eq!(find_stale_locks(&f.projects), f.locks());
    assert_eq!(clear_stale_locks(&f.projects), f.locks());
    assert_eq!((there(&f.locks()), there(&others)), (0, 2));
    assert!(find_stale_locks(&f.projects).is_empty());
    assert!(find_stale_locks(&f.projects.join("none")).is_empty());
}

#[test]
fn half_of_a_lock_goes_too() {
    for gone in 0..2 {
        let f = Fixture::new();
        std::fs::remove_file(&f.locks()[gone]).unwrap();
        assert_eq!(unlock(&f.project).unwrap(), [f.locks()[1 - gone].clone()]);
        assert_eq!(there(&f.locks()), 0);
    }
}

// ── after a bridge ──

#[test]
fn what_a_dead_bridge_leaves_goes() {
    let f = Fixture::new();
    let files = f.publish(0, false);
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!((there(&files), there(&f.locks())), (0, 0));
    // and nothing left is no error
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    // an endpoint cut off names no socket
    std::fs::write(&files[0], "{\"pid\"").unwrap();
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!(there(&files), 0);
}

#[test]
fn a_lock_held_stays_after_a_bridge() {
    let f = Fixture::new();
    let _ghidra = f.opened(&[]);
    let files = f.publish(0, false);
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!((there(&files), there(&f.locks())), (0, 2));
}

#[test]
fn a_gui_keeps_all_while_it_has_the_project() {
    let f = Fixture::new();
    let mut gui = f.opened(&["ghidra.GhidraRun"]);
    let files = f.publish(gui.0.id(), true);
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!((there(&files), there(&f.locks())), (3, 2));
    gui.0.kill().unwrap();
    gui.0.wait().unwrap();
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!((there(&files), there(&f.locks())), (0, 0));
}

#[test]
fn a_bridge_that_runs_keeps_its_endpoint() {
    let f = Fixture::new();
    let dir = f.dir.to_str().unwrap();
    let ours = Ends(runs(&mut shell("", &[MAIN_CLASS, dir, "/p/agx"])).0);
    let files = f.publish(ours.0.id(), false);
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!((there(&files), there(&f.locks())), (3, 2));
    // its pid may be another project's by now
    let other = Ends(runs(&mut shell("", &[MAIN_CLASS, "/state/9f9f", "/p/kc"])).0);
    f.publish(other.0.id(), false);
    cleanup_endpoint_files(&f.dir, &f.project).unwrap();
    assert_eq!((there(&files), there(&f.locks())), (0, 0));
}
