//! Where settings and gd's files are, and paths as they are written.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// `$XDG_CONFIG_HOME/ghidra` (default `~/.config/ghidra`, on every
/// platform): Ghidra's user settings dir, shared with gd.
#[must_use]
pub fn ghidra_settings_dir() -> Option<PathBuf> {
    xdg("XDG_CONFIG_HOME", ".config").map(|d| d.join("ghidra"))
}

/// `$VAR` if absolute, else `~/<fallback>`.
#[must_use]
pub fn xdg(var: &str, fallback: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| dirs::home_dir().map(|h| h.join(fallback)))
}

/// `/home/u/x` → `~/x` (display only).
#[must_use]
pub fn tilde(p: &Path) -> String {
    match dirs::home_dir().and_then(|h| p.strip_prefix(h).ok().map(Path::to_path_buf)) {
        Some(rel) if rel.as_os_str().is_empty() => "~".into(),
        Some(rel) => format!("~/{}", rel.display()),
        None => p.display().to_string(),
    }
}

/// Expand `~` and resolve a relative path against `base`.
pub(super) fn expand(raw: &str, base: &Path) -> PathBuf {
    let p = match raw.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => dirs::home_dir()
            .map(|h| h.join(rest.trim_start_matches('/')))
            .unwrap_or_else(|| PathBuf::from(raw)),
        _ => PathBuf::from(raw),
    };
    if p.is_absolute() { p } else { base.join(p) }
}

/// What Ghidra refuses a project's path for: the first folder or name in it
/// that starts with a dot.
#[must_use]
pub fn refused_part(project: &Path) -> Option<&OsStr> {
    project.components().find_map(|c| match c {
        Component::Normal(part) if part.as_encoded_bytes().starts_with(b".") => Some(part),
        _ => None,
    })
}

/// Where projects go when no setting says: into the user's cache folder,
/// unless Ghidra would refuse them there, as in the usual `~/.cache`.
pub(super) fn projects_dir(cache: Option<PathBuf>, home: Option<PathBuf>) -> PathBuf {
    cache
        .map(|c| c.join("gd/projects"))
        .filter(|p| refused_part(p).is_none())
        .unwrap_or_else(|| home.unwrap_or_default().join("gd-projects"))
}
