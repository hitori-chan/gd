//! gd's private state: dirs, scratch, endpoint paths, the bridge log.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use sha2::{Digest, Sha256};

use super::process::pid_alive;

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

/// Create `dir` (and parents) and restrict it to the owner: it holds the
/// control socket, the endpoint token, build scratch and the bridge log.
pub fn private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .with_context(|| format!("chmod 700 {}", dir.display()))?;
    Ok(())
}

/// A private scratch dir inside the project's state dir (never `/tmp`:
/// predictable names there are a symlink/race target): `TAG-PID-N`. Removed
/// on drop, or by the next of its tag when its gd was killed.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(state: &Path, tag: &str) -> Result<Self> {
        private_dir(state)?;
        for old in std::fs::read_dir(state).into_iter().flatten().flatten() {
            if made_by(&old.file_name().to_string_lossy(), tag).is_some_and(|gd| !pid_alive(gd)) {
                let _ = std::fs::remove_dir_all(old.path());
            }
        }
        // The first name free, taken by making it: never one in use.
        let pid = std::process::id();
        for n in 0u32.. {
            let p = state.join(format!("{tag}-{pid}-{n}"));
            match std::fs::create_dir(&p) {
                Ok(()) => {
                    private_dir(&p)?;
                    return Ok(Self(p));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| format!("create {}", p.display())),
            }
        }
        unreachable!("a name is free")
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// The pid of the gd that made the scratch dir `name`, one of `tag`'s.
fn made_by(name: &str, tag: &str) -> Option<u32> {
    let (pid, n) = name.strip_prefix(tag)?.strip_prefix('-')?.split_once('-')?;
    n.parse::<u32>().ok()?;
    pid.parse().ok()
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
pub(super) fn open_private_append(path: &Path) -> Result<std::fs::File> {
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
        // no process has that pid
        let (gone, other) = (format!("x-{}-0", u32::MAX), format!("y-{}-0", u32::MAX));
        for dir in [&*gone, &*other, "x-1-0", "x-old"] {
            std::fs::create_dir_all(d.path().join(dir).join("in")).unwrap();
        }
        let _ours = Scratch::new(d.path(), "x").unwrap();
        assert!(!d.path().join(gone).exists());
        for stays in [&*other, "x-1-0", "x-old"] {
            assert!(d.path().join(stays).is_dir(), "{stays}");
        }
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
