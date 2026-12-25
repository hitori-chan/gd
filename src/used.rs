//! What each program was made from, and when a command last used it: a
//! small file per program in its project, written by gd, read without a
//! bridge.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::bridge::{program_files, project_files};

/// A mark younger than this stays: a command costs no write.
const FRESH: Duration = Duration::from_secs(3600);

/// `/libs/libc.so` → `<project>.rep/gd/used/libs%2Flibc.so`.
fn mark_of(project: &Path, program: &str) -> PathBuf {
    let name = program
        .trim_start_matches('/')
        .replace('%', "%25")
        .replace('/', "%2F");
    project_files(project).join("gd/used").join(name)
}

/// Where a disk is mounted now, of a mountinfo's lines.
fn mounts(info: &str) -> Vec<PathBuf> {
    info.lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|m| {
            let m = m.replace("\\040", " ").replace("\\011", "\t");
            PathBuf::from(m.replace("\\012", "\n").replace("\\134", "\\"))
        })
        .collect()
}

fn mounted() -> Vec<PathBuf> {
    mounts(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default())
}

/// The mark of what is imported from `file`: its path, and where the disk
/// it is on is mounted.
fn text_of(file: &Path) -> Vec<u8> {
    let real = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
    let on = mounted()
        .into_iter()
        .filter(|m| real.starts_with(m))
        .max_by_key(|m| m.components().count());
    let mut out = file.as_os_str().as_encoded_bytes().to_vec();
    if let Some(m) = on {
        out.push(0);
        out.extend(m.as_os_str().as_encoded_bytes());
    }
    out
}

/// A command uses `program` now; `file`: what it is imported from. What
/// can't be written (a project that is only read) is left.
pub fn mark(project: &Path, program: &str, file: Option<&Path>) {
    let mark = mark_of(project, program);
    let now = SystemTime::now();
    let young = |at: SystemTime| now.duration_since(at).is_ok_and(|age| age < FRESH);
    let had = std::fs::metadata(&mark).and_then(|m| m.modified()).ok();
    if file.is_none() && had.is_some_and(young) || !project_files(project).is_dir() {
        return;
    }
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(mark.parent().unwrap_or(project))?;
        match file {
            Some(f) => std::fs::write(&mark, text_of(f)),
            None => std::fs::File::options()
                .create(true)
                .append(true)
                .open(&mark)?
                .set_modified(now),
        }
    };
    let _ = write();
}

/// A program is gone: so is its mark.
pub fn forget(project: &Path, program: &str) {
    let _ = std::fs::remove_file(mark_of(project, program));
}

pub struct Used {
    /// None: not known, as for a program gd didn't import.
    pub file: Option<PathBuf>,
    /// Where the file's disk was mounted.
    disk: Option<PathBuf>,
    /// The last command on it, or its last save if that is later.
    pub at: SystemTime,
    /// Bytes of its database.
    pub size: u64,
}

impl Used {
    /// The file was deleted; one that can't be looked for, its disk not
    /// mounted or its folder closed to us, may be there.
    #[must_use]
    pub fn gone(&self) -> bool {
        let (Some(file), Some(disk)) = (&self.file, &self.disk) else {
            return false;
        };
        matches!(file.try_exists(), Ok(false)) && mounted().contains(disk)
    }
}

pub fn of(project: &Path, program: &str) -> Used {
    use std::os::unix::ffi::OsStringExt;
    let mark = mark_of(project, program);
    let mut at = std::fs::metadata(&mark)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut size = 0;
    for f in program_files(project, program) {
        if let Ok(m) = std::fs::metadata(&f) {
            size += m.len();
            at = at.max(m.modified().unwrap_or(at));
        }
    }
    let text = std::fs::read(&mark).unwrap_or_default();
    let mut parts = text
        .split(|&b| b == 0)
        .map(|b| PathBuf::from(std::ffi::OsString::from_vec(b.to_vec())));
    let file = parts.next().filter(|f| !f.as_os_str().is_empty());
    let disk = parts.next();
    Used {
        file,
        disk,
        at,
        size,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_keeps_the_file_and_the_time() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        mark(&project, "/a", Some(Path::new("/x/a.so")));
        assert!(!dir.path().join("p.rep").exists(), "makes no project");
        std::fs::create_dir(dir.path().join("p.rep")).unwrap();
        assert!(of(&project, "/a").file.is_none());
        mark(&project, "/libs/a%b", Some(Path::new("/x/a b.so")));
        assert!(dir.path().join("p.rep/gd/used/libs%2Fa%25b").is_file());
        let old = SystemTime::now() - Duration::from_secs(90 * 86400);
        let set = |at| {
            let f = std::fs::File::options()
                .append(true)
                .open(mark_of(&project, "libs/a%b"))
                .unwrap();
            f.set_modified(at).unwrap();
        };
        set(old);
        assert_eq!(of(&project, "/libs/a%b").at, old);
        // the next command: the time is new, the file still known
        mark(&project, "/libs/a%b", None);
        let u = of(&project, "/libs/a%b");
        assert!(u.at > old && u.file.as_deref() == Some(Path::new("/x/a b.so")));
        forget(&project, "/libs/a%b");
        assert!(of(&project, "/libs/a%b").file.is_none());
    }

    #[test]
    fn a_file_is_gone_only_from_a_disk_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        std::fs::create_dir(dir.path().join("p.rep")).unwrap();
        let file = dir.path().join("a.so");
        std::fs::write(&file, "a").unwrap();
        mark(&project, "a", Some(&file));
        assert!(!of(&project, "a").gone());
        std::fs::remove_file(&file).unwrap();
        assert!(of(&project, "a").gone());
        std::fs::write(mark_of(&project, "a"), "/media/stick/a.so\0/media/stick").unwrap();
        let u = of(&project, "a");
        assert_eq!(u.file.as_deref(), Some(Path::new("/media/stick/a.so")));
        assert!(!u.gone(), "not mounted");
        let info = "36 35 98:0 /mnt1 /media/my\\040stick rw - ext4 /dev/sdb rw\n25 1 8:1 / / rw";
        assert_eq!(mounts(info), [Path::new("/media/my stick"), Path::new("/")]);
    }
}
