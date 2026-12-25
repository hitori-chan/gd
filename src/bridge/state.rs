//! gd's private state: dirs, scratch, endpoint paths, the bridge log.

use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use sha2::{Digest, Sha256};

/// gd's state: `$XDG_STATE_HOME/gd` (default `~/.local/state/gd`).
pub fn state_base() -> Result<PathBuf> {
    crate::config::xdg("XDG_STATE_HOME", ".local/state")
        .map(|d| d.join("gd"))
        .ok_or_else(|| anyhow!("cannot determine state dir"))
}

pub fn state_dir(project_path: &Path) -> Result<PathBuf> {
    Ok(state_base()?
        .join("bridge")
        .join(project_hash(project_path)))
}

/// Where the matches of pairs of programs are kept.
pub fn matches_dir() -> Result<PathBuf> {
    Ok(state_base()?.join("match"))
}

/// Create `dir` and those above it that are missing, the owner's alone: it
/// holds the control socket, the endpoint token, build scratch and the
/// bridge log.
pub fn private_dir(dir: &Path) -> Result<()> {
    let mut made = std::fs::DirBuilder::new();
    made.recursive(true);
    std::os::unix::fs::DirBuilderExt::mode(&mut made, 0o700);
    made.create(dir)
        .with_context(|| format!("create {}", dir.display()))?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .with_context(|| format!("chmod 700 {}", dir.display()))?;
    Ok(())
}

/// A private scratch dir inside the project's state dir (never `/tmp`:
/// predictable names there are a symlink/race target): `TAG-PID-N`, and a
/// lock on it while its gd lives. Removed on drop, or by the next of its tag
/// when its gd was killed.
pub struct Scratch {
    path: PathBuf,
    _alive: File,
}

impl Scratch {
    pub fn new(state: &Path, tag: &str) -> Result<Self> {
        private_dir(state)?;
        let locked = |dir: &Path| -> std::io::Result<File> {
            let dir = File::open(dir)?;
            dir.lock()?;
            Ok(dir)
        };
        // One at a time: a dir just made isn't locked yet.
        let _turn = locked(state).with_context(|| format!("lock {}", state.display()))?;
        for old in std::fs::read_dir(state).into_iter().flatten().flatten() {
            if is_of(&old.file_name().to_string_lossy(), tag)
                && File::open(old.path()).is_ok_and(|dir| dir.try_lock().is_ok())
            {
                let _ = std::fs::remove_dir_all(old.path());
            }
        }
        // The first name free, taken by making it: never one in use.
        let pid = std::process::id();
        for n in 0u32.. {
            let path = state.join(format!("{tag}-{pid}-{n}"));
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    private_dir(&path)?;
                    let alive =
                        locked(&path).with_context(|| format!("lock {}", path.display()))?;
                    return Ok(Self {
                        path,
                        _alive: alive,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("create {}", path.display())),
            }
        }
        unreachable!("a name is free")
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// `name` is `TAG-PID-N`.
fn is_of(name: &str, tag: &str) -> bool {
    let numbers = name.strip_prefix(tag).and_then(|n| n.strip_prefix('-'));
    let number = |n: &str| n.parse::<u32>().is_ok();
    numbers
        .and_then(|n| n.split_once('-'))
        .is_some_and(|(pid, n)| number(pid) && number(n))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// sha256 of the project's path, hex, first 16 chars. Links in it are
/// resolved, so a project reached through one has one bridge; of what isn't
/// made yet (`<dir>/<name>` itself never is a file), those above it.
pub fn project_hash(project_path: &Path) -> String {
    let canonical = project_path
        .ancestors()
        .skip(1)
        .find_map(|dir| {
            let below = project_path.strip_prefix(dir).ok()?;
            Some(dir.canonicalize().ok()?.join(below))
        })
        .unwrap_or_else(|| project_path.to_path_buf());
    let mut h = Sha256::new();
    h.update(canonical.to_string_lossy().as_bytes());
    let digest = h.finalize();
    super::hex_of(&digest[..8])
}

pub fn endpoint_path(dir: &Path) -> PathBuf {
    dir.join("endpoint")
}

pub fn starting_path(dir: &Path) -> PathBuf {
    dir.join("starting")
}

pub fn bridge_log_path(dir: &Path) -> PathBuf {
    dir.join("bridge.log")
}

/// Open `path` for appending, owner-only.
pub fn open_private_append(path: &Path) -> Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
        .with_context(|| format!("open {}", path.display()))
}

pub(super) fn indent(s: &str, n: usize) -> String {
    let pad = " ".repeat(n);
    s.lines()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn log_tail(path: &Path, lines: usize) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default())
        .lines()
        .rev()
        .take(lines)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_through_a_link_has_one_state_dir() {
        let d = tempfile::tempdir().unwrap();
        let (real, link) = (d.path().join("real"), d.path().join("link"));
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(project_hash(&real.join("p")), project_hash(&link.join("p")));
        // the same before its folder is made as after
        let first = project_hash(&link.join("projects/p"));
        std::fs::create_dir(real.join("projects")).unwrap();
        assert_eq!(project_hash(&link.join("projects/p")), first);
        assert_eq!(project_hash(&real.join("projects/p")), first);
    }

    #[test]
    fn state_is_the_owners_alone() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("gd/bridge/x");
        private_dir(&dir).unwrap();
        let log = d.path().join("gd/deleted.jsonl");
        open_private_append(&log).unwrap();
        let mode = |p: &Path| {
            let mode = std::fs::metadata(p).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777
        };
        assert_eq!(mode(&log), 0o600);
        // those made on the way too
        for dir in dir.ancestors().take(3) {
            assert_eq!(mode(dir), 0o700, "{}", dir.display());
        }
    }

    #[test]
    fn scratch_dirs_are_each_their_own() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (
            Scratch::new(d.path(), "x").unwrap(),
            Scratch::new(d.path(), "x").unwrap(),
        );
        assert_ne!(a.path(), b.path());
        let gone = a.path().to_path_buf();
        drop(a);
        assert!(!gone.exists() && b.path().is_dir());
    }

    #[test]
    fn scratch_of_a_gd_that_was_killed_goes() {
        let d = tempfile::tempdir().unwrap();
        // a container's processes have numbers of their own
        let (far, near) = (
            format!("x-{}-0", u32::MAX),
            format!("x-{}-0", std::process::id()),
        );
        for dir in [&*far, &*near, "y-1-0", "x-old"] {
            std::fs::create_dir_all(d.path().join(dir).join("in")).unwrap();
        }
        let alive = std::fs::File::open(d.path().join(&far)).unwrap();
        alive.lock().unwrap();
        let ours = Scratch::new(d.path(), "x").unwrap();
        assert!(!d.path().join(&near).join("in").exists(), "nobody has it");
        for stays in [&*far, "y-1-0", "x-old"] {
            assert!(d.path().join(stays).join("in").is_dir(), "{stays}");
        }
        drop(alive);
        let _next = Scratch::new(d.path(), "x").unwrap();
        assert!(!d.path().join(far).exists() && ours.path().is_dir());
    }

    #[test]
    fn scratch_is_ones_own_from_the_start() {
        let d = tempfile::tempdir().unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..50 {
                        let ours = Scratch::new(d.path(), "x").unwrap();
                        std::fs::write(ours.path().join("f"), "").unwrap();
                    }
                });
            }
        });
    }

    #[test]
    fn project_hash_stable_and_short() {
        let a = project_hash(Path::new("/home/u/gd-projects/proj"));
        let b = project_hash(Path::new("/home/u/gd-projects/proj"));
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        assert_ne!(a, project_hash(Path::new("/home/u/gd-projects/other")));
    }
}
