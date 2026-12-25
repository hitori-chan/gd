//! Processes: which one is a bridge, and how it ends.
//!
//! Pids are used again. So a process is held by a pidfd, which is about the
//! one it was opened for, gone or not, and what is signalled is a `Bridge`,
//! checked to be one, or a child gd `Started`: never a number.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::ptr;
use std::time::Duration;

use super::MAIN_CLASS;
use crate::wait::{self, Deadline};

/// How long a killed process may take to go.
const KILLED: Duration = Duration::from_secs(5);
/// How long a child that is of no use gets to end by itself.
const ASKED: Duration = Duration::from_secs(2);

/// There is a process `pid`, and it hasn't exited.
#[must_use]
pub fn pid_alive(pid: u32) -> bool {
    // One the system won't tell of may be there.
    Process::open(pid).map_or(true, |p| p.is_some_and(|p| !p.exited()))
}

/// The process `pid` is a bridge of gd's.
#[must_use]
pub fn process_is_bridge(pid: u32) -> bool {
    matches!(Bridge::open(pid), Ok(Some(_)))
}

struct Process {
    pid: u32,
    fd: OwnedFd,
}

/// Who gets a signal.
#[derive(Clone, Copy)]
enum To {
    Itself,
    /// All in the group it leads or, itself gone, has led.
    Group,
}

impl Process {
    /// None: there is none, as of 0, and of the id of another's thread,
    /// which is a number of the same kind.
    fn open(pid: u32) -> io::Result<Option<Self>> {
        let Ok(id @ 1..) = libc::pid_t::try_from(pid) else {
            return Ok(None);
        };
        // SAFETY: two numbers go in; what comes out is checked, and ours.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) };
        if fd >= 0 {
            let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
            return Ok(Some(Self { pid, fd }));
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::ESRCH | libc::EINVAL | libc::ENOENT) => Ok(None),
            _ => Err(e),
        }
    }

    /// Whether it exits before the deadline. A zombie nobody has reaped has.
    fn gone_by(&self, until: Deadline) -> bool {
        // What can't be waited for isn't known to be gone.
        wait::ready(self.fd.as_fd(), libc::POLLIN, until).unwrap_or(false)
    }

    fn exited(&self) -> bool {
        self.gone_by(Deadline::after(Some(Duration::ZERO)))
    }

    /// None are left once it has exited.
    fn arguments(&self) -> Vec<Vec<u8>> {
        let raw = std::fs::read(format!("/proc/{}/cmdline", self.pid)).unwrap_or_default();
        // Asked after the reading: until it has exited the pid is its own.
        if self.exited() {
            return Vec::new();
        }
        raw.split(|&b| b == 0).map(<[u8]>::to_vec).collect()
    }

    /// Whether there was someone to get it.
    fn signal(&self, signal: libc::c_int, to: To) -> bool {
        let scope = match to {
            To::Itself => 0,
            To::Group => libc::PIDFD_SIGNAL_PROCESS_GROUP,
        };
        // SAFETY: an open descriptor, numbers, and no siginfo.
        let r = unsafe {
            let info = ptr::null::<libc::siginfo_t>();
            let fd = self.fd.as_raw_fd();
            libc::syscall(libc::SYS_pidfd_send_signal, fd, signal, info, scope)
        };
        r == 0
    }

    /// `signal` to its group; to itself alone if it leads none, or the one gd
    /// is in (gd run by a script in a bridge), or if the kernel (before 6.9)
    /// can't do it by pidfd: a decompiler ends by itself without its JVM.
    fn signal_group(&self, signal: libc::c_int) {
        // SAFETY: asks for a number.
        let gds = unsafe { libc::getpgrp() };
        if u32::try_from(gds) == Ok(self.pid) || !self.signal(signal, To::Group) {
            self.signal(signal, To::Itself);
        }
    }

    /// SIGKILL to its group: whether it is gone then.
    fn kill(&self) -> bool {
        self.signal_group(libc::SIGKILL);
        self.gone_by(Deadline::after(Some(KILLED)))
    }
}

/// A process that is a bridge: `bridge.Main` is one of its arguments. A
/// Ghidra GUI with gd's plugin in it is none.
pub struct Bridge(Process);

impl Bridge {
    /// None: `pid` is no bridge.
    pub fn open(pid: u32) -> io::Result<Option<Self>> {
        let is_bridge = |p: &Process| p.arguments().iter().any(|a| a == MAIN_CLASS.as_bytes());
        Ok(Process::open(pid)?.filter(is_bridge).map(Self))
    }

    /// The bridge whose state is in `dir`. A pid out of a file there may be
    /// another project's bridge by now.
    pub fn of(dir: &Path, pid: u32) -> io::Result<Option<Self>> {
        Ok(Self::open(pid)?.filter(|b| b.serves(dir)))
    }

    /// `bridge.Main DIR PROJECT`: by the directory's name, which is made of
    /// the project's path, as a link may lead to those above it.
    fn serves(&self, dir: &Path) -> bool {
        let args = self.0.arguments();
        let main = args.iter().position(|a| a == MAIN_CLASS.as_bytes());
        main.and_then(|at| args.get(at + 1))
            .is_some_and(|d| Path::new(OsStr::from_bytes(d)).file_name() == dir.file_name())
    }

    /// The project it serves.
    #[must_use]
    pub fn project(&self) -> Option<PathBuf> {
        let args = self.0.arguments();
        let main = args.iter().position(|a| a == MAIN_CLASS.as_bytes())?;
        args.get(main + 2).map(|p| OsStr::from_bytes(p).into())
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.0.pid
    }

    /// Wait for it to exit, `grace` at most (None: for ever): whether it has.
    #[must_use]
    pub fn wait_gone(&self, grace: Option<Duration>) -> bool {
        self.0.gone_by(Deadline::after(grace))
    }

    /// Ask it to end, which it does by itself once its programs are saved:
    /// whether it has, `grace` at most later.
    #[must_use]
    pub fn terminate(&self, grace: Option<Duration>) -> bool {
        self.0.signal(libc::SIGTERM, To::Itself);
        self.wait_gone(grace)
    }

    /// Kill it, and the decompilers it started. Whether it is gone.
    #[must_use]
    pub fn kill(&self) -> bool {
        self.0.kill()
    }
}

/// A child of gd's that leads a process group: whatever it starts is in it.
pub struct Started {
    child: Child,
    process: Process,
}

impl Started {
    pub fn spawn(cmd: &mut Command) -> io::Result<Self> {
        let mut child = cmd.process_group(0).spawn()?;
        // A child's pid is its own until gd reaps it.
        let e = match Process::open(child.id()) {
            Ok(Some(process)) => return Ok(Self { child, process }),
            Ok(None) => io::ErrorKind::NotFound.into(),
            Err(e) => e,
        };
        let _ = child.kill();
        let _ = child.wait();
        Err(e)
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.process.pid
    }

    /// Wait for it to exit until the deadline: whether it has. It stays to be
    /// reaped.
    #[must_use]
    pub fn gone_by(&self, until: Deadline) -> bool {
        self.process.gone_by(until)
    }

    /// End it, if it hasn't, and all it started: asked first, killed when
    /// that takes too long. How it ended; None if it didn't.
    pub fn end(self) -> Option<ExitStatus> {
        self.end_within(ASKED)
    }

    fn end_within(mut self, asked: Duration) -> Option<ExitStatus> {
        let until = Deadline::after(Some(asked));
        self.process.signal_group(libc::SIGTERM);
        if self.gone_by(until) {
            // Reaped it is no more in the group: who is, is what it left.
            let _ = self.child.wait();
            while self.process.signal(0, To::Group) && !until.passed() {
                until.sleep(Duration::from_millis(10));
            }
        }
        let gone = self.process.kill();
        gone.then(|| self.child.wait().ok()).flatten()
    }
}

#[cfg(test)]
pub(super) mod tests;
