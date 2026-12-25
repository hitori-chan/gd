//! Locks: one gd at a time starts a project's bridge; Ghidra's own lock on
//! a project, never deleted while held; and what a dead bridge leaves.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};

use super::gui::gui_in;
use super::process::Bridge;
use super::state::{endpoint_path, open_private_append, private_dir, starting_path, state_dir};
use super::{project_name, projects_in, split_project_path};
use crate::config::Config;
use crate::error::{Code, Error};
use crate::transport::EndpointFile;
use crate::wait::Deadline;

// ── gd's: who starts the bridge ───────────────────────────────────────────

/// Run `f` as the only gd that starts or replaces the project's bridge: the
/// others wait here, and then find it running.
pub fn with_startup_lock<T>(
    project: &Path,
    config: &Config,
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    // The holder's whole start, and what it does before and after.
    let patience = config.launch_timeout().unwrap_or(DAY) + Duration::from_secs(30);
    let Some(_held) = startup_lock(&state_dir(project)?, patience)? else {
        return Err(Error::hinted(
            Code::Busy,
            format!(
                "waited {patience:?} for another gd, which may be starting the bridge of {}",
                project_name(project)
            ),
            ["`gd status` lists the bridges that run; try again"],
        )
        .into());
    };
    f()
}

/// The lock, held until the file is dropped or this process ends, however it
/// does. None: `patience` ran out.
fn startup_lock(dir: &Path, patience: Duration) -> Result<Option<File>> {
    let (until, path) = (Deadline::after(Some(patience)), starting_path(dir));
    loop {
        private_dir(dir)?;
        let file = open_private_append(&path)?;
        while let Err(e) = file.try_lock() {
            match e {
                TryLockError::WouldBlock if until.passed() => return Ok(None),
                TryLockError::WouldBlock => until.sleep(Duration::from_millis(20)),
                TryLockError::Error(e) => {
                    return Err(e).with_context(|| format!("lock {}", path.display()));
                }
            }
        }
        // gd never deletes the file by itself, but with the whole directory
        // (`gd proj rm`).
        if is_at(&file, &path)? {
            return Ok(Some(file));
        }
    }
}

/// The process that is to be the bridge, in the file its gd holds the lock
/// on (None: there is no such any more), for the next one to hold it when
/// that gd is killed.
pub(super) fn set_starting(dir: &Path, pid: Option<u32>) -> io::Result<()> {
    let text = pid.map_or(String::new(), |pid| pid.to_string());
    std::fs::write(starting_path(dir), text)
}

/// The bridge a gd has started there, which was never seen ready.
pub fn starting(dir: &Path) -> io::Result<Option<Bridge>> {
    let text = std::fs::read_to_string(starting_path(dir)).unwrap_or_default();
    text.parse().map_or(Ok(None), |pid| Bridge::of(dir, pid))
}

/// The file open is the one at `path` still. Else others lock another one,
/// and the lock on this one is worth nothing.
fn is_at(file: &File, path: &Path) -> io::Result<bool> {
    let open = file.metadata()?;
    Ok(std::fs::metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == (open.dev(), open.ino())))
}

// ── Ghidra's: who has the project open ────────────────────────────────────

/// Ghidra's files beside a project: who has it, for people to read, and the
/// one it holds a lock on while the project is open.
fn lock_files(project: &Path) -> [PathBuf; 2] {
    let (folder, name) = split_project_path(project);
    [
        folder.join(format!("{name}.lock")),
        folder.join(format!("{name}.lock~")),
    ]
}

/// A write lock on a whole file, as Java's `FileChannel.tryLock` takes it.
fn whole_file() -> libc::flock {
    // SAFETY: numbers alone, for which 0 is from the start and to the end.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    lock
}

/// The process that has the project open in Ghidra: the kernel knows. It is
/// 0 when somebody has, or may have, and nobody can say who: a process
/// outside of this container, a file gd may not read.
#[must_use]
pub fn project_lock_holder(project: &Path) -> Option<u32> {
    let [_, locked] = lock_files(project);
    let Ok(file) = File::open(&locked) else {
        return locked.exists().then_some(0);
    };
    let mut lock = whole_file();
    // SAFETY: F_GETLK writes the flock it is given.
    let r = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &raw mut lock) };
    if r == 0 && lock.l_type == libc::F_UNLCK as libc::c_short {
        return None;
    }
    // Negative where no process of this system holds it.
    Some(if r == 0 {
        u32::try_from(lock.l_pid).unwrap_or(0)
    } else {
        0
    })
}

/// A lock's holder, for a message.
#[must_use]
pub fn holder_name(pid: u32) -> String {
    match pid {
        0 => "a process gd can't see".into(),
        _ => format!("pid {pid}"),
    }
}

/// The lock files there are that mean something only while the lock is held.
fn left_behind(project: &Path) -> Vec<PathBuf> {
    let [who, locked] = lock_files(project);
    // Where files can't be locked Ghidra makes the first one alone, and
    // nothing says whether its maker still runs.
    let alone = std::fs::read_to_string(&who).is_ok_and(|t| t.contains("=File Lock"));
    let who = Some(who).filter(|f| !alone && f.exists());
    who.into_iter()
        .chain(Some(locked).filter(|f| f.exists()))
        .collect()
}

/// The lock files of the projects in the folder that nobody has open. Of its
/// projects alone: any other `X.lock` there is somebody else's.
#[must_use]
pub fn find_stale_locks(projects_dir: &Path) -> Vec<PathBuf> {
    projects_in(projects_dir)
        .into_iter()
        .filter(|p| project_lock_holder(p).is_none())
        .flat_map(|p| left_behind(&p))
        .collect()
}

/// Delete them: those that went.
#[must_use]
pub fn clear_stale_locks(projects_dir: &Path) -> Vec<PathBuf> {
    projects_in(projects_dir)
        .into_iter()
        .flat_map(|p| unlock(&p).unwrap_or_default())
        .collect()
}

/// Delete the lock files of a project nobody has open: those that went.
///
/// The lock is taken for that: a Ghidra that opens the project meanwhile
/// finds it locked, and doesn't lock a file about to go, which would leave
/// the project open to another.
fn unlock(project: &Path) -> io::Result<Vec<PathBuf>> {
    let files = left_behind(project);
    if files.is_empty() {
        return Ok(files);
    }
    let [_, locked] = lock_files(project);
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&locked)?;
    let lock = whole_file();
    // SAFETY: F_SETLK reads the flock it is given.
    if unsafe { libc::fcntl(held.as_raw_fd(), libc::F_SETLK, &raw const lock) } != 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::EAGAIN | libc::EACCES) => Ok(Vec::new()),
            _ => Err(e),
        };
    }
    if !is_at(&held, &locked)? {
        return Ok(Vec::new()); // one closed the project, one opened it
    }
    // From here on nothing may open the locked file and close it: with any
    // descriptor of it a process gives up its locks.
    for f in files.iter().chain([&locked]) {
        remove(f)?;
    }
    drop(held);
    Ok(files)
}

/// It may be gone already.
fn remove(file: &Path) -> io::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

// ── after a bridge ────────────────────────────────────────────────────────

/// `cleanup_endpoint_files`, but not while a gd starts a bridge there, which
/// does it first: what is found may be the new one's.
pub fn clean_up(dir: &Path, project: &Path) -> Result<()> {
    let _held = if dir.is_dir() {
        let Some(lock) = startup_lock(dir, Duration::ZERO)? else {
            return Ok(());
        };
        Some(lock)
    } else {
        None
    };
    cleanup_endpoint_files(dir, project)
}

/// Delete what a bridge that is gone left: its endpoint file and socket in
/// `dir`, the project's state, and Ghidra's lock files.
///
/// Nothing while the endpoint is of a Ghidra GUI that has the project open,
/// or of a bridge that runs (another gd may have started one just now, or it
/// is only busy): nobody would find it again.
pub fn cleanup_endpoint_files(dir: &Path, project: &Path) -> Result<()> {
    let endpoint = endpoint_path(dir);
    let ef = EndpointFile::read(&endpoint);
    if gui_in(dir, project).is_some() {
        return Ok(());
    }
    if let Some(ef) = &ef
        && Bridge::of(dir, ef.pid)?.is_some()
    {
        return Ok(());
    }
    let socket = ef.map(|ef| ef.socket);
    for f in [endpoint, dir.join("bridge.sock")].iter().chain(&socket) {
        remove(f).with_context(|| format!("remove {}", f.display()))?;
    }
    unlock(project).with_context(|| format!("remove the lock of {}", project.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests;
