//! Ghidra + JDK discovery.

use std::path::{Path, PathBuf};

use crate::error::Error;

/// The Ghidra gd is written for, its latest release: an older one is
/// refused, as the bridge is compiled against its classes.
pub const GHIDRA_MIN: &str = "12.2";

/// What that Ghidra needs (its `application.java.min`).
pub const JDK_MIN: u32 = 25;

/// A resolved Ghidra installation.
#[derive(Debug, Clone)]
pub struct Ghidra {
    pub dir: PathBuf,
    pub version: String,
    /// Where it came from (for messages).
    pub source: String,
}

impl Ghidra {
    fn from(mut self, source: &str) -> Self {
        self.source = source.to_string();
        self
    }

    /// The install at `dir`, with its `application.version` (`12.2`).
    pub fn detect(dir: &Path) -> Option<Self> {
        if !dir.join("support/analyzeHeadless").exists() {
            return None;
        }
        let version = property(dir, "application.version")?;
        Some(Self {
            dir: absolute(dir),
            version,
            source: String::new(),
        })
    }

    /// Where this Ghidra keeps the user's settings, its extensions among
    /// them: `~/.config/ghidra/ghidra_12.2_PUBLIC`. As Ghidra finds it
    /// (`ApplicationUtilities.getDefaultUserSettingsDir`): in a place
    /// outside the home directory the user's name is part of it.
    #[must_use]
    pub fn settings_dir(&self) -> Option<PathBuf> {
        let release = property(&self.dir, "application.release.name")?;
        let release: String = release.split_whitespace().collect();
        let (user, home) = account()?;
        let of = |config: &Path| {
            let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            if real(config).starts_with(real(&home)) {
                config.join("ghidra")
            } else {
                config.join(format!("{user}-ghidra"))
            }
        };
        let base = launch_setting(&self.dir, "application.settingsdir")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
            .filter(|p| p.is_absolute())
            .map_or_else(|| home.join(".config/ghidra"), |p| of(&p));
        Some(base.join(format!(
            "ghidra_{}_{}",
            self.version,
            release.to_uppercase()
        )))
    }

    /// This install, or the error that it is too old.
    fn supported(self) -> Result<Self, Error> {
        if version_key(&self.version) >= version_key(GHIDRA_MIN) {
            return Ok(self);
        }
        Err(Error::GhidraInvalid(format!(
            "{} ({}) is Ghidra {}: gd needs {GHIDRA_MIN} or later",
            self.dir.display(),
            self.source,
            self.version
        )))
    }
}

/// `key` in the install's `application.properties`.
fn property(install: &Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(install.join("Ghidra/application.properties")).ok()?;
    let value = |l: &str| Some(l.strip_prefix(key)?.strip_prefix('=')?.trim().to_string());
    text.lines().find_map(value)
}

/// The Java property `key`, when the install's `launch.properties` sets it.
fn launch_setting(install: &Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(install.join("support/launch.properties")).ok()?;
    let value = |l: &str| {
        let arg = l
            .strip_prefix("VMARGS=")
            .or_else(|| l.strip_prefix("VMARGS_LINUX="))?;
        let v = arg.strip_prefix("-D")?.strip_prefix(key)?;
        Some(v.strip_prefix('=')?.trim().to_string())
    };
    text.lines().find_map(value).filter(|v| !v.is_empty())
}

/// The user's name and home directory as Java has them: the account's, not
/// `$USER` and `$HOME`.
fn account() -> Option<(String, PathBuf)> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: getpwuid returns null or a record that is valid until the next
    // call; gd makes this one from its main thread only.
    unsafe {
        let user = libc::getpwuid(libc::getuid());
        if user.is_null() {
            return None;
        }
        let text = |p| std::ffi::CStr::from_ptr(p);
        Some((
            text((*user).pw_name).to_string_lossy().into_owned(),
            PathBuf::from(std::ffi::OsStr::from_bytes(text((*user).pw_dir).to_bytes())),
        ))
    }
}

/// Well-known install locations.
const COMMON_INSTALL_DIRS: &[&str] = &["/opt/ghidra", "/usr/share/ghidra", "/usr/local/ghidra"];

/// Ghidra's own user settings dir (`~/.config/ghidra`): `lastrun` holds the
/// install it last ran from, `ghidra_<ver>_*/java_home.save` the JDK it
/// picked.
fn ghidra_settings() -> Option<PathBuf> {
    crate::config::ghidra_settings_dir()
}

/// Dirs scanned for versioned installs (`ghidra_12.2_PUBLIC`, …).
fn versioned_roots() -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from("/opt")];
    v.extend(dirs::home_dir());
    if let Some(data) = dirs::data_dir() {
        v.push(data.join("ghidra")); // `gd setup`
    }
    v
}

/// Newest Ghidra install among the `ghidra*` entries of `roots`.
fn newest_versioned(roots: &[PathBuf]) -> Option<Ghidra> {
    roots
        .iter()
        .filter_map(|r| std::fs::read_dir(r).ok())
        .flat_map(|rd| rd.flatten())
        .filter(|e| e.file_name().to_string_lossy().starts_with("ghidra"))
        .filter_map(|e| Ghidra::detect(&e.path()))
        .max_by_key(|g| version_key(&g.version))
}

/// `12.2.1` → `[12, 2, 1]` (non-numeric parts sort first).
fn version_key(v: &str) -> Vec<u32> {
    v.split(['.', '_', '-'])
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

/// Resolve the Ghidra install: configured (`install_dir` key, i.e.
/// `GD_INSTALL_DIR`, `GHIDRA_INSTALL_DIR` or a config file, with its source label) > `ghidra`
/// launcher on PATH (symlinks resolved) > the install Ghidra last ran from >
/// well-known locations > newest versioned dir in `/opt`, `~`, `gd setup`'s
/// dir.
///
/// A configured dir that is not a Ghidra install, or is an old one, is an
/// error, never skipped; an old one found elsewhere is passed over for a
/// newer, and named when there is none.
pub fn resolve_install(configured: Option<(PathBuf, String)>) -> Result<Ghidra, Error> {
    if let Some((p, label)) = configured {
        return Ghidra::detect(&p)
            .ok_or_else(|| {
                Error::GhidraInvalid(format!("{} ({label}) is not a Ghidra install", p.display()))
            })?
            .from(&label)
            .supported();
    }
    // `ghidra` on PATH: installers symlink it to <root>/ghidraRun.
    let on_path = || {
        let launcher = std::fs::canonicalize(which("ghidra")?).ok()?;
        Some(Ghidra::detect(launcher.parent()?)?.from("PATH ghidra"))
    };
    let last_run = || {
        let last = std::fs::read_to_string(ghidra_settings()?.join("lastrun")).ok()?;
        Some(Ghidra::detect(Path::new(last.trim()))?.from("Ghidra lastrun"))
    };
    let found = std::iter::once_with(on_path)
        .chain(std::iter::once_with(last_run))
        .chain(
            COMMON_INSTALL_DIRS
                .iter()
                .map(|d| Some(Ghidra::detect(Path::new(d))?.from("well-known dir"))),
        )
        .chain(std::iter::once_with(|| {
            Some(newest_versioned(&versioned_roots())?.from("newest ghidra* dir"))
        }));
    first_supported(found.flatten())
}

/// The first of `found` gd can use, else why the first one can't be.
fn first_supported(found: impl Iterator<Item = Ghidra>) -> Result<Ghidra, Error> {
    let mut old = None;
    for g in found {
        match g.supported() {
            Ok(g) => return Ok(g),
            Err(e) => old = old.or(Some(e)),
        }
    }
    Err(old.unwrap_or(Error::GhidraNotFound))
}

/// The bridge starts in a folder of its own, wherever a relative `PATH` or
/// `JAVA_HOME` was found from.
fn absolute(dir: &Path) -> PathBuf {
    std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf())
}

/// A resolved JDK.
#[derive(Debug, Clone)]
pub struct Jdk {
    pub home: PathBuf,
    pub major: u32,
    /// Where it came from (for messages).
    pub source: String,
}

impl Jdk {
    /// Validate a candidate JDK home: a full JDK (`bin/java` and
    /// `bin/javac`, which compiles the bridge) of `JDK_MIN` or later.
    fn check(home: &Path, source: String) -> Option<Jdk> {
        if !home.join("bin/java").exists() || !home.join("bin/javac").exists() {
            return None;
        }
        let major = probe_major(home).filter(|&m| m >= JDK_MIN)?;
        Some(Jdk {
            home: absolute(home),
            major,
            source,
        })
    }
}

/// JDK major version: the `release` file (no process spawn — this runs on
/// bridge spawns and `doctor`), falling back to `java -version`.
fn probe_major(home: &Path) -> Option<u32> {
    if let Some(v) = std::fs::read_to_string(home.join("release"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("JAVA_VERSION="))
                .map(|v| v.trim().trim_matches('"').to_string())
        })
        .and_then(|v| parse_major(&v))
    {
        return Some(v);
    }
    let out = std::process::Command::new(home.join("bin/java"))
        .arg("-version")
        .output()
        .ok()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = format!("{stderr}{stdout}");
    // e.g. `openjdk version "27" 2026-09-15` or `... version "25.0.1"`
    let line = text.lines().find(|l| l.contains("version"))?;
    parse_major(line.split('"').nth(1)?)
}

/// `27` / `25.0.1` / `27-ea` → major.
fn parse_major(v: &str) -> Option<u32> {
    v.split(['.', '_', '-', '+']).next()?.parse().ok()
}

/// JDK homes Ghidra saved (`java_home.save`), most recently written first.
fn ghidra_saved_jdks() -> Vec<PathBuf> {
    let Some(rd) = ghidra_settings().and_then(|d| std::fs::read_dir(d).ok()) else {
        return Vec::new();
    };
    let mut saved: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let f = e.path().join("java_home.save");
            let t = f.metadata().and_then(|m| m.modified()).ok()?;
            Some((t, PathBuf::from(std::fs::read_to_string(&f).ok()?.trim())))
        })
        .collect();
    saved.sort_by_key(|s| std::cmp::Reverse(s.0));
    saved.into_iter().map(|(_, p)| p).collect()
}

/// JDKs in `/usr/lib/jvm`, newest major first.
fn system_jdks() -> Vec<Jdk> {
    let root = "/usr/lib/jvm";
    let Ok(rd) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut v: Vec<Jdk> = rd
        .flatten()
        .filter_map(|e| Jdk::check(&e.path(), root.into()))
        .collect();
    v.sort_by_key(|j| std::cmp::Reverse(j.major));
    v
}

/// The JDK Ghidra itself launches with, so the bridge compiles for the JVM
/// that runs it: Ghidra's LaunchSupport (launch.properties
/// `JAVA_HOME_OVERRIDE` > its saved choice > its own search), run with
/// `java` from PATH, else `JAVA_HOME`, as `support/launch.sh` does. When
/// LaunchSupport cannot run: `JAVA_HOME`, `java` on PATH, the JDKs Ghidra
/// saved, then the newest in `/usr/lib/jvm`.
pub fn resolve_jdk(ghidra: &Ghidra) -> Result<Jdk, Error> {
    if let Some(jdk) =
        launch_support_jdk(ghidra).and_then(|h| Jdk::check(&h, "Ghidra launcher".into()))
    {
        return Ok(jdk);
    }
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    if let Some(jh) = std::env::var_os("JAVA_HOME").filter(|v| !v.is_empty()) {
        candidates.push((PathBuf::from(jh), "JAVA_HOME".into()));
    }
    // .../bin/java → home is two up
    if let Some(home) = which("java")
        .and_then(|j| std::fs::canonicalize(j).ok())
        .and_then(|t| Some(t.parent()?.parent()?.to_path_buf()))
    {
        candidates.push((home, "PATH java".into()));
    }
    candidates.extend(
        ghidra_saved_jdks()
            .into_iter()
            .map(|p| (p, "Ghidra java_home.save".into())),
    );
    candidates
        .into_iter()
        .find_map(|(home, source)| Jdk::check(&home, source))
        .or_else(|| system_jdks().into_iter().next())
        .ok_or(Error::JdkNotFound)
}

/// Ask Ghidra's LaunchSupport for its JDK home (no `-save`: read-only).
fn launch_support_jdk(ghidra: &Ghidra) -> Option<PathBuf> {
    let jar = ghidra.dir.join("support").join("LaunchSupport.jar");
    if !jar.is_file() {
        return None;
    }
    let java = which("java").or_else(|| {
        let jh = PathBuf::from(std::env::var_os("JAVA_HOME")?);
        Some(jh.join("bin").join("java")).filter(|p| p.is_file())
    })?;
    let out = std::process::Command::new(java)
        .arg("-cp")
        .arg(&jar)
        .arg("LaunchSupport")
        .arg(&ghidra.dir)
        .arg("-jdk_home")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    let home = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !home.is_empty()).then(|| PathBuf::from(home))
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Ghidra install of `version` at `dir`.
    fn install(dir: &Path, version: &str) {
        std::fs::create_dir_all(dir.join("support")).unwrap();
        std::fs::create_dir_all(dir.join("Ghidra")).unwrap();
        std::fs::write(dir.join("support/analyzeHeadless"), "#!/bin/sh\n").unwrap();
        std::fs::write(
            dir.join("Ghidra/application.properties"),
            format!("application.name=Ghidra\napplication.version={version}\n"),
        )
        .unwrap();
    }

    #[test]
    fn an_install_is_told_from_the_root() {
        let dir = tempfile::tempdir().unwrap();
        install(dir.path(), "12.2");
        let mut from_here = PathBuf::new();
        for _ in std::env::current_dir().unwrap().components().skip(1) {
            from_here.push("..");
        }
        from_here.push(dir.path().strip_prefix("/").unwrap());
        let found = Ghidra::detect(&from_here).unwrap().dir;
        assert!(found.is_absolute(), "{}", found.display());
    }

    #[test]
    fn settings_are_where_ghidra_keeps_them() {
        let dir = tempfile::tempdir().unwrap();
        let of = |setting: &str| {
            install(dir.path(), "12.2");
            let props = dir.path().join("Ghidra/application.properties");
            let text = std::fs::read_to_string(&props).unwrap();
            std::fs::write(&props, text + "application.release.name=My Dev\n").unwrap();
            let args = format!("VMARGS=-Dfile.encoding=UTF8\nVMARGS={setting}\n");
            std::fs::write(dir.path().join("support/launch.properties"), args).unwrap();
            Ghidra::detect(dir.path()).unwrap().settings_dir().unwrap()
        };
        let (user, home) = account().unwrap();
        // The user's own place, and one all users may share.
        assert_eq!(
            of(&format!("-Dapplication.settingsdir={}/x", home.display())),
            home.join("x/ghidra/ghidra_12.2_MYDEV")
        );
        assert_eq!(
            of("-Dapplication.settingsdir=/nowhere/x"),
            PathBuf::from(format!("/nowhere/x/{user}-ghidra/ghidra_12.2_MYDEV"))
        );
        let usual = of("-Dapplication.settingsdir=");
        assert!(usual.ends_with("ghidra_12.2_MYDEV") && usual.is_absolute());
    }

    #[test]
    fn detect_reads_the_version_of_an_install() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Ghidra::detect(dir.path()).is_none());
        install(dir.path(), "12.2");
        assert_eq!(Ghidra::detect(dir.path()).unwrap().version, "12.2");
        std::fs::remove_file(dir.path().join("Ghidra/application.properties")).unwrap();
        assert!(Ghidra::detect(dir.path()).is_none(), "no version");
    }

    #[test]
    fn an_old_ghidra_is_refused_and_passed_over() {
        let root = tempfile::tempdir().unwrap();
        let at = |v: &str| {
            let d = root.path().join(v);
            install(&d, v);
            Ghidra::detect(&d).unwrap().from("test")
        };
        let err = resolve_install(Some((at("12.1.4").dir, "install_dir".into()))).unwrap_err();
        assert!(
            err.to_string()
                .ends_with("12.1.4 (install_dir) is Ghidra 12.1.4: gd needs 12.2 or later"),
            "{err}"
        );
        let first = |v: &[&str]| first_supported(v.iter().map(|v| at(v)));
        assert_eq!(
            first(&["12.1.4", "12.2.1", "12.2"]).unwrap().version,
            "12.2.1"
        );
        assert_eq!(first(&["13.0"]).unwrap().version, "13.0");
        let err = first(&["12.1.4", "11.4"]).unwrap_err().to_string();
        assert!(err.contains("is Ghidra 12.1.4"), "{err}");
        assert!(matches!(first(&[]), Err(Error::GhidraNotFound)));
    }

    #[test]
    fn jdk_check_requires_javac() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("jdk");
        std::fs::create_dir_all(home.join("bin")).unwrap();
        std::fs::write(home.join("bin").join("java"), "#!/bin/sh\n").unwrap();
        // no javac → rejected
        assert!(Jdk::check(&home, "test".into()).is_none());
        std::fs::write(home.join("bin").join("javac"), "#!/bin/sh\n").unwrap();
        // probe_major will fail (not a real java) → still None
        assert!(Jdk::check(&home, "test".into()).is_none());
    }

    #[test]
    fn newest_versioned_install_wins() {
        let root = tempfile::tempdir().unwrap();
        for v in ["12.2", "12.10", "9.2"] {
            install(&root.path().join(format!("ghidra_{v}_PUBLIC")), v);
        }
        std::fs::create_dir_all(root.path().join("ghidra-projects")).unwrap();
        let g = newest_versioned(&[root.path().to_path_buf()]).unwrap();
        assert_eq!(g.version, "12.10");
    }

    #[test]
    fn major_version_forms() {
        assert_eq!(parse_major("27"), Some(27));
        assert_eq!(parse_major("25.0.1"), Some(25));
        assert_eq!(parse_major("27-ea"), Some(27));
        assert_eq!(parse_major("x"), None);
    }

    #[test]
    fn jdk_release_file_avoids_spawning_java() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("jdk");
        std::fs::create_dir_all(home.join("bin")).unwrap();
        // Not executable: probing must come from `release`, not `java -version`.
        std::fs::write(home.join("bin").join("java"), "").unwrap();
        std::fs::write(home.join("bin").join("javac"), "").unwrap();
        let of = |v: &str| {
            let text = format!("IMPLEMENTOR=\"x\"\nJAVA_VERSION=\"{v}\"\n");
            std::fs::write(home.join("release"), text).unwrap();
            Jdk::check(&home, "test".into()).map(|j| j.major)
        };
        assert_eq!(of("25.0.1"), Some(25));
        assert_eq!(of("21.0.4"), None, "older than Ghidra needs");
    }
}
