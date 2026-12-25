//! Configuration: one key set ([`KEYS`]), layered, in Ghidra's own places
//! and naming.
//!
//! Precedence (highest wins): flag > env (`GHIDRA_<KEY>`, `.` → `_`; e.g.
//! `GHIDRA_INSTALL_DIR`) > workspace `.ghidra.toml` (nearest at or above the
//! cwd) > global `$XDG_CONFIG_HOME/ghidra/ghidra.toml` (next to Ghidra's own
//! settings) > discovery > default.
//!
//! Both files take the same keys. Paths expand `~` and resolve relative to
//! the file that holds them (env paths: the cwd). The workspace file's
//! `[db]` table is the workspace's programs (`crate::workspace`).

mod keys;
mod layer;
mod paths;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{Error, Result};
use keys::{display_value, parse_value};
use paths::expand;

pub use keys::{KEYS, Key, Kind, env_name, spec};
pub use layer::Layer;
pub use paths::{ghidra_settings_dir, refused_part, tilde, xdg};

/// Workspace file, looked up in the cwd and each parent.
pub const LOCAL_FILE: &str = ".ghidra.toml";

/// Global file, in Ghidra's settings dir ([`ghidra_settings_dir`]).
pub const GLOBAL_FILE: &str = "ghidra.toml";

/// Where a value came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Env(String),
    File(PathBuf),
    Default,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Env(v) => write!(f, "env {v}"),
            Source::File(p) => write!(f, "{}", tilde(p)),
            Source::Default => f.write_str("default"),
        }
    }
}

/// The resolved configuration: env + workspace + global layers.
#[derive(Clone, Debug)]
pub struct Config {
    /// Key → (env var, value), validated at load.
    env: BTreeMap<String, (String, toml::Value)>,
    /// Nearest `.ghidra.toml`, if any.
    pub local: Option<Layer>,
    /// The global file (empty when it does not exist).
    pub global: Layer,
    cwd: PathBuf,
}

impl Config {
    /// Load for the current process (cwd, environment).
    pub fn load() -> Result<Self> {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        Self::load_with(&cwd, &Self::global_path()?, |k| {
            std::env::var(k).ok().filter(|v| !v.is_empty())
        })
    }

    /// Where the settings files are, and nothing of what they say: for
    /// `cfg unset`, on one that can't be loaded.
    pub fn unread() -> Result<Self> {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let layer = |path| Layer {
            path,
            values: BTreeMap::new(),
        };
        Ok(Self {
            env: BTreeMap::new(),
            local: Self::find_local(&cwd).map(layer),
            global: layer(Self::global_path()?),
            cwd,
        })
    }

    /// Load with an explicit cwd, global file and env lookup (tests).
    pub fn load_with(
        cwd: &Path,
        global: &Path,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let mut vars = BTreeMap::new();
        for k in KEYS {
            let var = env_name(k.name);
            if let Some(raw) = env(&var) {
                let v =
                    parse_value(k.kind, &raw).map_err(|e| Error::Config(format!("{var}: {e}")))?;
                vars.insert(k.name.to_string(), (var, v));
            }
        }
        let local = Self::find_local(cwd).map(|p| Layer::read(&p)).transpose()?;
        Ok(Self {
            env: vars,
            local,
            global: Layer::read(global)?,
            cwd: cwd.to_path_buf(),
        })
    }

    /// `$XDG_CONFIG_HOME/ghidra/ghidra.toml` (default
    /// `~/.config/ghidra/ghidra.toml`).
    pub fn global_path() -> Result<PathBuf> {
        ghidra_settings_dir()
            .map(|d| d.join(GLOBAL_FILE))
            .ok_or_else(|| Error::Config("cannot determine the config dir".into()))
    }

    /// Nearest `.ghidra.toml` at or above `cwd`.
    #[must_use]
    pub fn find_local(cwd: &Path) -> Option<PathBuf> {
        crate::workspace::find(cwd)
    }

    /// The layer `cfg set/unset` writes: the nearest `.ghidra.toml` (or a
    /// new one in the cwd) when `local`, else the global file.
    #[must_use]
    pub fn writable(&self, local: bool) -> Layer {
        if !local {
            return self.global.clone();
        }
        self.local.clone().unwrap_or_else(|| Layer {
            path: self.cwd.join(LOCAL_FILE),
            values: BTreeMap::new(),
        })
    }

    /// The working directory this config was loaded for.
    #[must_use]
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// Raw value of `key` and its source (env > workspace > global); no
    /// defaults. Path values are expanded.
    #[must_use]
    pub fn lookup(&self, key: &str) -> Option<(toml::Value, Source)> {
        let kind = spec(key).ok()?.kind;
        // A project given as a path (`re/agx.gpr`, `~/p`) resolves like one.
        let pathlike = |s: &str| key == "project" && (s.contains('/') || s.starts_with('~'));
        let resolve = |v: &toml::Value, base: &Path| match v.as_str() {
            Some(s) if kind == Kind::Path || pathlike(s) => {
                toml::Value::String(expand(s, base).to_string_lossy().into_owned())
            }
            _ => v.clone(),
        };
        if let Some((var, v)) = self.env.get(key) {
            return Some((resolve(v, &self.cwd), Source::Env(var.clone())));
        }
        [self.local.as_ref(), Some(&self.global)]
            .into_iter()
            .flatten()
            .find_map(|l| {
                l.get(key)
                    .map(|v| (resolve(v, l.base()), Source::File(l.path.clone())))
            })
    }

    /// Effective value as text (with the built-in default) and its source.
    #[must_use]
    pub fn effective(&self, key: &str) -> Option<(String, Source)> {
        if let Some((v, s)) = self.lookup(key) {
            return Some((display_value(&v), s));
        }
        let d = match (key, spec(key).ok()?) {
            ("projects_dir", _) => Self::default_projects_dir(),
            (_, k) if k.default.is_empty() => return None,
            (_, k) if k.kind == Kind::Path => expand(k.default, &self.cwd),
            (_, k) => PathBuf::from(k.default),
        };
        Some((d.display().to_string(), Source::Default))
    }

    #[must_use]
    pub fn text(&self, key: &str) -> Option<String> {
        self.lookup(key)
            .and_then(|(v, _)| v.as_str().map(str::to_string))
    }

    /// A configured path and a label for messages (`install_dir from env
    /// GHIDRA_INSTALL_DIR`).
    #[must_use]
    pub fn path(&self, key: &str) -> Option<(PathBuf, String)> {
        self.lookup(key)
            .and_then(|(v, s)| Some((PathBuf::from(v.as_str()?), format!("{key} from {s}"))))
    }

    /// A number key, with its default.
    fn number(&self, key: &str) -> u64 {
        self.lookup(key)
            .and_then(|(v, _)| v.as_integer())
            .or_else(|| spec(key).ok()?.default.parse().ok())
            .map_or(0, |n| n.max(0) as u64)
    }

    /// Seconds; 0 → `None` (unbounded).
    fn secs(&self, key: &str) -> Option<Duration> {
        Some(self.number(key))
            .filter(|&n| n > 0)
            .map(Duration::from_secs)
    }

    /// Resolved Ghidra install (config > discovery).
    pub fn ghidra(&self) -> Result<crate::ghidra::Ghidra> {
        crate::ghidra::resolve_install(self.path("install_dir"))
    }

    /// Projects base dir.
    #[must_use]
    pub fn projects_dir(&self) -> PathBuf {
        self.path("projects_dir")
            .map_or_else(Self::default_projects_dir, |(p, _)| p)
    }

    /// Projects dir when none is set.
    #[must_use]
    pub fn default_projects_dir() -> PathBuf {
        paths::projects_dir(dirs::cache_dir(), dirs::home_dir())
    }

    #[must_use]
    pub fn project(&self) -> Option<String> {
        self.text("project")
    }

    /// User scripts dir (Ghidra's default: `~/ghidra_scripts`).
    #[must_use]
    pub fn scripts_dir(&self) -> PathBuf {
        self.effective("scripts_dir")
            .map_or_else(|| PathBuf::from("."), |(p, _)| PathBuf::from(p))
    }

    /// Output format name (`auto` by default).
    #[must_use]
    pub fn format(&self) -> String {
        self.text("format").unwrap_or_else(|| "auto".into())
    }

    /// Default row limit; `None` = all.
    #[must_use]
    pub fn limit(&self) -> Option<usize> {
        Some(self.number("limit") as usize).filter(|&n| n > 0)
    }

    /// Bridge launch readiness cap (JVM start + project open + binary load).
    #[must_use]
    pub fn launch_timeout(&self) -> Option<Duration> {
        self.secs("timeout.launch")
    }

    /// Grace to drain jobs on stop before the process group is killed.
    #[must_use]
    pub fn shutdown_timeout(&self) -> Option<Duration> {
        self.secs("timeout.shutdown")
    }

    /// Reply wait for quick commands.
    #[must_use]
    pub fn read_timeout(&self) -> Option<Duration> {
        self.secs("timeout.read")
    }

    /// Reply wait for long commands (import, analyze, decompile, …):
    /// unbounded unless `timeout.read` is set explicitly.
    #[must_use]
    pub fn long_read_timeout(&self) -> Option<Duration> {
        self.lookup("timeout.read")?;
        self.read_timeout()
    }

    /// How long a reconnect retries while a bridge (re)starts (at least 1 s).
    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.number("timeout.connect").max(1))
    }

    /// Ghidra-side decompile limit per function (0 = none).
    #[must_use]
    pub fn decompile_timeout_secs(&self) -> u32 {
        u32::try_from(self.number("timeout.decompile")).unwrap_or(u32::MAX)
    }
}
