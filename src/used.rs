//! What each program was made from, and when a command last used it: a
//! small file per program in its project, written by gd, read without a
//! bridge.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::bridge::{program_files, project_files, project_programs};
use crate::workspace::{Entry, Part};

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

/// The mark of what is imported from `of`: its file, where the disk that is
/// on is mounted, the part, and, once it is imported, the file as it was
/// read (`seen`).
fn text_of(of: &Entry, seen: Option<&str>) -> Vec<u8> {
    let file = &of.file;
    let real = file.canonicalize().unwrap_or_else(|_| file.clone());
    let on = mounted()
        .into_iter()
        .filter(|m| real.starts_with(m))
        .max_by_key(|m| m.components().count())
        .unwrap_or_default();
    let part = of.field().map(|(kind, name)| format!("{kind} {name}"));
    let mut out = file.as_os_str().as_encoded_bytes().to_vec();
    out.push(0);
    out.extend(on.as_os_str().as_encoded_bytes());
    out.push(0);
    out.extend(part.unwrap_or_default().as_bytes());
    if let Some(seen) = seen {
        out.push(0);
        out.extend(seen.as_bytes());
    }
    out
}

/// What tells a file from itself once it was written to: its size and time.
#[must_use]
pub fn seen(file: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(file).ok()?;
    Some(format!("{} {}.{:09}", m.len(), m.mtime(), m.mtime_nsec()))
}

/// A command uses `program` now. What can't be written (a project that is
/// only read) is left, here and below.
pub fn mark(project: &Path, program: &str) {
    let mark = mark_of(project, program);
    let now = SystemTime::now();
    let young = |at: SystemTime| now.duration_since(at).is_ok_and(|age| age < FRESH);
    let had = std::fs::metadata(&mark).and_then(|m| m.modified()).ok();
    if had.is_some_and(young) || !project_files(project).is_dir() {
        return;
    }
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(mark.parent().unwrap_or(project))?;
        std::fs::File::options()
            .create(true)
            .append(true)
            .open(&mark)?
            .set_modified(now)
    };
    let _ = write();
}

/// `program` is made of `of`, whose file was `seen` before it was read.
pub fn made(project: &Path, program: &str, of: &Entry, seen: Option<&str>) {
    if project_files(project).is_dir() {
        let mark = mark_of(project, program);
        let _ = std::fs::create_dir_all(mark.parent().unwrap_or(project));
        let _ = std::fs::write(mark, text_of(of, seen));
    }
}

/// The mark of a new program while it is imported: it says all but how the
/// file was `seen`. When the reply is lost it stays, and says no more than
/// that this may be what the program is made of.
pub struct UnderWay {
    mark: PathBuf,
    text: Vec<u8>,
}

impl UnderWay {
    /// For a program that isn't there. None: another gd is importing it, or
    /// didn't hear how that ended.
    #[must_use]
    pub fn begin(project: &Path, program: &str, of: &Entry) -> Option<Self> {
        use std::io::Write;
        let (mark, text) = (mark_of(project, program), text_of(of, None));
        if !project_files(project).is_dir() {
            return None;
        }
        std::fs::create_dir_all(mark.parent()?).ok()?;
        if !read(&mark).under_way() {
            let _ = std::fs::remove_file(&mark); // of one that is gone
        }
        let mut file = std::fs::File::create_new(&mark).ok()?;
        file.write_all(&text).ok()?;
        Some(Self { mark, text })
    }

    /// There is no program of it; but another gd may have made one since.
    pub fn failed(self) {
        if std::fs::read(&self.mark).is_ok_and(|now| now == self.text) {
            let _ = std::fs::remove_file(self.mark);
        }
    }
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
    /// What of the file it is.
    part: Option<Part>,
    /// The file when it was read. None: that import may not have ended.
    pub seen: Option<String>,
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

    /// An import that isn't known to have ended.
    fn under_way(&self) -> bool {
        self.part.is_some() && self.seen.is_none()
    }

    /// The file and the part the program is made of, when the mark says both.
    #[must_use]
    pub fn entry(&self) -> Option<Entry> {
        Some(Entry {
            file: self.file.clone()?,
            part: self.part.clone()?,
        })
    }
}

/// The files the project's programs are made of, as far as is known, then
/// those of the imports that go on.
#[must_use]
pub fn files(project: &Path) -> Vec<PathBuf> {
    let there = project_programs(project)
        .into_iter()
        .map(|p| of(project, &p));
    let marks = std::fs::read_dir(project_files(project).join("gd/used"));
    let under_way = marks
        .into_iter()
        .flatten()
        .flatten()
        .map(|mark| read(&mark.path()))
        .filter(Used::under_way);
    there.chain(under_way).filter_map(|u| u.file).collect()
}

pub fn of(project: &Path, program: &str) -> Used {
    let mut used = read(&mark_of(project, program));
    for f in program_files(project, program) {
        if let Ok(m) = std::fs::metadata(&f) {
            used.size += m.len();
            used.at = used.at.max(m.modified().unwrap_or(used.at));
        }
    }
    used
}

/// What a mark says. One that is not of this gd's making may say less.
fn read(mark: &Path) -> Used {
    use std::os::unix::ffi::OsStringExt;
    let text = std::fs::read(mark).unwrap_or_default();
    let mut fields = text.split(|&b| b == 0).map(<[u8]>::to_vec);
    let mut path = || {
        let field = std::ffi::OsString::from_vec(fields.next()?);
        Some(PathBuf::from(field)).filter(|p| !p.as_os_str().is_empty())
    };
    let (file, disk) = (path(), path());
    let mut word = || String::from_utf8(fields.next()?).ok();
    Used {
        file,
        disk,
        part: word().and_then(|part| match part.split_once(' ') {
            Some((kind, name)) => Part::of(kind, name),
            None => part.is_empty().then_some(Part::Whole),
        }),
        seen: word(),
        at: std::fs::metadata(mark)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH),
        size: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_keeps_the_file_and_the_time() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        made(&project, "/a", &Entry::whole("/x/a.so"), None);
        mark(&project, "/a");
        assert!(!dir.path().join("p.rep").exists(), "makes no project");
        std::fs::create_dir(dir.path().join("p.rep")).unwrap();
        assert!(of(&project, "/a").file.is_none());
        made(&project, "/libs/a%b", &Entry::whole("/x/a b.so"), None);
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
        mark(&project, "/libs/a%b");
        let u = of(&project, "/libs/a%b");
        assert!(u.at > old && u.file.as_deref() == Some(Path::new("/x/a b.so")));
        forget(&project, "/libs/a%b");
        assert!(of(&project, "/libs/a%b").file.is_none());
    }

    #[test]
    fn a_mark_has_the_part_and_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        std::fs::create_dir(dir.path().join("p.rep")).unwrap();
        let says = || {
            let u = of(&project, "a");
            (u.entry(), u.seen)
        };
        let parts = [
            Part::Whole,
            Part::Arch("arm64".into()),
            Part::Kext("com.a.Foo".into()),
            Part::Image("/usr/lib/lib a.dylib".into()),
        ];
        for part in parts {
            let file = PathBuf::from("/x/a");
            let entry = Entry { file, part };
            made(&project, "a", &entry, Some("5 1.000000002"));
            let was = (Some(entry.clone()), Some("5 1.000000002".to_string()));
            assert_eq!(says(), was);
            assert!(files(&project).is_empty(), "no such program");
        }
        let (one, other) = (Entry::whole("/x/a"), Entry::whole("/x/b"));
        let ours = UnderWay::begin(&project, "a", &one).unwrap();
        assert!(UnderWay::begin(&project, "a", &other).is_none());
        assert_eq!(says(), (Some(one.clone()), None));
        assert_eq!(files(&project), [Path::new("/x/a")]);
        ours.failed();
        assert_eq!(says(), (None, None));
        // the other gd was faster
        let ours = UnderWay::begin(&project, "a", &one).unwrap();
        made(&project, "a", &other, Some("6 1.0"));
        ours.failed();
        assert_eq!(says(), (Some(other), Some("6 1.0".into())));
        // of whatever makes them
        for text in [
            "",
            "\0",
            "/x/a",
            "/x/a\0/",
            "/x/a\0/\0sheep a",
            "\0\0\0\0\0",
        ] {
            std::fs::write(mark_of(&project, "a"), text).unwrap();
            assert_eq!(says().0, None, "{text:?}");
        }
    }

    #[test]
    fn a_file_is_gone_only_from_a_disk_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        std::fs::create_dir(dir.path().join("p.rep")).unwrap();
        let file = dir.path().join("a.so");
        std::fs::write(&file, "a").unwrap();
        made(&project, "a", &Entry::whole(&file), None);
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
