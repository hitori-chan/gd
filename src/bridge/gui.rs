//! Ghidra's GUI: gd's module there, whose plugin (`bridge/gui/`) runs the
//! bridge in the GUI on the project it has open; and what gd must not do
//! to such a bridge.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use super::compile::{ensure_compiled, source_build_id};
use super::state::{endpoint_path, state_base, state_dir};
use super::{project_lock_holder, project_name};
use crate::config::tilde;
use crate::error::{Code, Error};
use crate::ghidra::{Ghidra, Jdk};
use crate::transport::EndpointFile;

/// What the plugin reads: `build` and `state`. Not Ghidra's
/// `extension.properties`: Ghidra loads any module in `Extensions/`, and of
/// one with that file the CodeBrowser asks at every start whether to
/// configure its plugin, until that tool is saved.
const PROPERTIES: &str = "gd.properties";
/// The module, as files under its directory; its `Module.manifest` is empty.
const FILES: [&str; 3] = ["lib/gd.jar", "Module.manifest", PROPERTIES];

/// gd's plugin in the user's settings of a Ghidra.
#[derive(Debug, PartialEq, Eq)]
pub enum Plugin {
    Missing,
    /// This gd's, for this Ghidra.
    Ours,
    /// From another gd or Ghidra, or for another state directory.
    Outdated,
}

pub fn plugin_dir(ghidra: &Ghidra) -> Result<PathBuf> {
    let settings = ghidra
        .settings_dir()
        .ok_or_else(|| anyhow!("cannot tell where {} keeps settings", ghidra.dir.display()))?;
    Ok(settings.join("Extensions/gd"))
}

/// The build the plugin's properties say it is.
fn installed(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join(PROPERTIES)).ok()?;
    text.lines()
        .find_map(|l| Some(l.strip_prefix("build=")?.to_string()))
}

fn properties(ghidra: &Ghidra) -> Result<String> {
    Ok(format!(
        "ghidra={}\nbuild={}\nstate={}\n",
        ghidra.version,
        source_build_id(),
        // As java.util.Properties reads it.
        state_base()?.to_string_lossy().replace('\\', "\\\\"),
    ))
}

pub fn plugin(ghidra: &Ghidra) -> Result<Plugin> {
    let dir = plugin_dir(ghidra)?;
    Ok(match std::fs::read_to_string(dir.join(PROPERTIES)) {
        Err(_) => Plugin::Missing,
        Ok(t) if t == properties(ghidra)? => Plugin::Ours,
        Ok(_) => Plugin::Outdated,
    })
}

/// Put the plugin in place, over an older one. Every file is
/// renamed into place: a Ghidra that runs keeps the ones it has open.
pub fn install(ghidra: &Ghidra, jdk: &Jdk) -> Result<PathBuf> {
    let dir = plugin_dir(ghidra)?;
    let empty = std::fs::read_dir(&dir).map_or(true, |mut d| d.next().is_none());
    if !empty && installed(&dir).is_none() {
        return Err(Error::hinted(
            Code::BadState,
            format!("{} is not gd's", tilde(&dir)),
            ["move it away, then `gd gui install`"],
        )
        .into());
    }
    let classes = ensure_compiled(ghidra, jdk)?.join("bin/main");
    put(&dir, &properties(ghidra)?, |to| jar(jdk, &classes, to))?;
    Ok(dir)
}

/// The module's files into `dir`. The one that says it is gd's comes first,
/// of no build until the others are there: a half of it can be put again,
/// and taken out.
fn put(dir: &Path, properties: &str, jar: impl Fn(&Path) -> std::io::Result<()>) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    if installed(dir).is_none() {
        let mark = dir.join(PROPERTIES);
        std::fs::write(&mark, "build=\n").with_context(|| format!("write {}", mark.display()))?;
    }
    let lib = dir.join("lib");
    std::fs::create_dir_all(&lib).with_context(|| format!("create {}", lib.display()))?;
    for file in FILES {
        let (to, new) = (dir.join(file), dir.join(format!("{file}.new")));
        match file {
            PROPERTIES => std::fs::write(&new, properties),
            "Module.manifest" => std::fs::write(&new, ""),
            _ => jar(&new),
        }
        .and_then(|()| std::fs::rename(&new, &to))
        .with_context(|| format!("write {}", to.display()))?;
    }
    Ok(())
}

fn jar(jdk: &Jdk, classes: &Path, to: &Path) -> std::io::Result<()> {
    let out = std::process::Command::new(jdk.home.join("bin/jar"))
        .args(["--create", "--file"])
        .arg(to)
        .arg("-C")
        .arg(classes)
        .arg(".")
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    Err(std::io::Error::other(format!(
        "jar failed: {}",
        said.trim()
    )))
}

/// Take the plugin out: gd's files only. None: there is none.
pub fn uninstall(ghidra: &Ghidra) -> Result<Option<PathBuf>> {
    let dir = plugin_dir(ghidra)?;
    if installed(&dir).is_none() {
        return Ok(None);
    }
    take_out(&dir)?;
    Ok(Some(dir))
}

fn take_out(dir: &Path) -> Result<()> {
    for f in FILES {
        // and what an install that was stopped left
        for f in [&format!("{f}.new"), f] {
            match std::fs::remove_file(dir.join(f)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("remove {f}"));
                }
                _ => {}
            }
        }
    }
    let _ = std::fs::remove_dir(dir.join("lib"));
    std::fs::remove_dir(dir)
        .with_context(|| format!("{} stays: it has files that are not gd's", tilde(dir)))
}

/// The Ghidra GUI that serves the project through the plugin, by its pid.
/// The project's lock says the process still has it.
#[must_use]
pub fn gui_of(project_path: &Path) -> Option<u32> {
    gui_in(&state_dir(project_path).ok()?, project_path)
}

/// The same, with the project's state in `dir`.
pub(super) fn gui_in(dir: &Path, project_path: &Path) -> Option<u32> {
    let ef = EndpointFile::read(&endpoint_path(dir)).filter(|ef| ef.gui)?;
    (project_lock_holder(project_path) == Some(ef.pid)).then_some(ef.pid)
}

/// An error when the project is open in Ghidra's GUI: its bridge stays.
pub fn not_in_gui(project_path: &Path) -> Result<()> {
    let Some(pid) = gui_of(project_path) else {
        return Ok(());
    };
    Err(Error::hinted(
        Code::BadState,
        format!(
            "{} is open in Ghidra's GUI (pid {pid}), which gd does not stop",
            project_name(project_path)
        ),
        ["`gd save` saves a program; close the project there to end it"],
    )
    .into())
}

/// Why gd can't talk to a GUI's bridge.
pub(super) fn outdated(ef: &EndpointFile) -> Error {
    Error::hinted(
        Code::BadState,
        format!(
            "the plugin in Ghidra's GUI (pid {}) is another gd's",
            ef.pid
        ),
        ["`gd gui install` puts this one's there, then restart Ghidra"],
    )
}

/// The process is a Ghidra GUI: `ghidraRun`'s launcher class is among its
/// arguments, or it is PyGhidra's.
fn is_gui(pid: u32) -> bool {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|&b| b == 0)
        .any(|a| a == b"ghidra.GhidraRun" || a == b"pyghidra.ghidra_launch")
}

/// The way on from a project that `pid`, no bridge of gd's, has locked.
pub(super) fn locked_tips(pid: u32, ghidra: &Ghidra) -> Vec<String> {
    let close = "another Ghidra holds it: close the project there";
    if !is_gui(pid) {
        return vec![close.into()];
    }
    vec![
        match plugin(ghidra) {
            Ok(Plugin::Ours) => "gd's plugin loads as Ghidra starts: restart Ghidra, and gd works on the project open there",
            _ => "`gd gui install`, then restart Ghidra: gd works on the project open there",
        }
        .into(),
        "or close the project there".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_a_module_is_gds() {
        let d = tempfile::tempdir().unwrap();
        let dir = &d.path().join("Extensions/gd");
        let cut_off = |to: &Path| {
            std::fs::write(to, "PK")?;
            Err(std::io::Error::other("disk full"))
        };
        let whole = |to: &Path| std::fs::write(to, "PK");
        assert!(put(dir, "build=1\n", cut_off).is_err());
        assert_eq!(installed(dir).as_deref(), Some(""));
        put(dir, "build=1\n", whole).unwrap();
        assert_eq!(installed(dir).as_deref(), Some("1"));
        assert!(FILES.iter().all(|f| dir.join(f).is_file()));
        // one of its files gone, one half made
        std::fs::remove_file(dir.join("lib/gd.jar")).unwrap();
        assert!(put(dir, "build=2\n", cut_off).is_err());
        take_out(dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn a_gui_is_told_by_its_launcher() {
        assert!(!is_gui(std::process::id()));
        let mut fake = super::super::process::tests::waits_as("ghidra.GhidraRun");
        let (gui, bridge) = (
            is_gui(fake.id()),
            super::super::process_is_bridge(fake.id()),
        );
        fake.kill().unwrap();
        let _ = fake.wait();
        assert!(gui && !bridge);
    }
}
