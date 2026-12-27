//! Bridge lifecycle: probe, ensure (start), stop.
//!
//! The bridge is a Ghidra module gd compiles (the sources under `bridge/`, entry
//! `bridge.Main`, a `GhidraLaunchable`) and launches the way
//! `analyzeHeadless` does: Ghidra's LaunchSupport VM args,
//! `ghidra.Ghidra bridge.Main <endpoint-dir> <project>`. It opens (or
//! creates) the project, binds a Unix socket and writes its own `endpoint`
//! file; readiness is `endpoint present && ping ok`.
//!
//! A project open in Ghidra's GUI is served from there (`gui`): gd finds
//! that bridge the same way, and never starts, stops or replaces it.

mod compile;
mod gui;
mod launch;
mod locks;
mod process;
mod state;
mod unsaved;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, anyhow};

use crate::client::BridgeClient;
use crate::config::Config;
use crate::error::{Code, Error};
use crate::ghidra::{Ghidra, Jdk};
use crate::notes::note;

pub use crate::transport::EndpointFile;
pub use compile::{ensure_compiled, hex_of, source_build_id};
pub use gui::{Plugin, gui_of, install, not_in_gui, plugin, plugin_dir, uninstall};
pub use launch::spawn;
pub use locks::{
    clean_up, clear_stale_locks, find_stale_locks, holder_name, project_lock_holder,
    with_startup_lock,
};
use process::Bridge;
use process::pid_alive;
pub use process::process_is_bridge;
pub use state::{
    Scratch, endpoint_path, matches_dir, open_private_append, private_dir, project_hash,
    state_base, state_dir,
};

/// The bridge's launcher class.
const MAIN_CLASS: &str = "bridge.Main";

/// How long a bridge that works may take to answer a `ping`: no job is in
/// its way.
const PING: Duration = Duration::from_secs(5);

/// A live, connected bridge: the liveness probe's connection is reused for
/// the whole invocation (one connect + one ping, not two of each).
pub struct Live {
    pub ef: EndpointFile,
    pub client: BridgeClient,
    /// The `ping` reply (api, program, …) — control-plane, no lane hop.
    pub ping: serde_json::Value,
}

/// Bridge state for a project.
pub enum Probe {
    /// No endpoint, dead PID, or unreachable.
    Down,
    /// Reachable and speaking our API level.
    Live(Box<Live>),
    /// Reachable but built by another gd (different API level or bridge
    /// source): must be restarted before use.
    Stale { ef: EndpointFile, reason: String },
    /// Reachable, but no use, and why: it has more connections than it
    /// takes, or it is another gd's plugin in Ghidra's GUI. There, so never
    /// started again.
    Refused(Error),
}

/// The endpoint in `dir`, a project's state, while its process is there:
/// that project's bridge, or a Ghidra GUI with gd's plugin.
#[must_use]
pub fn live_endpoint(dir: &Path) -> Option<EndpointFile> {
    EndpointFile::read(&endpoint_path(dir)).filter(|ef| {
        // One the system won't tell of may be there.
        ef.gui && pid_alive(ef.pid) || !matches!(Bridge::of(dir, ef.pid), Ok(None))
    })
}

/// Probe a project's bridge: endpoint PID alive + connect + ping + API.
pub fn probe(project_path: &Path) -> Probe {
    let dir = state_dir(project_path).ok();
    let Some(ef) = dir.and_then(|dir| live_endpoint(&dir)) else {
        return Probe::Down;
    };
    let Ok(mut client) = BridgeClient::connect(&ef, PING) else {
        return Probe::Down;
    };
    match client.ping(PING) {
        Ok(ping) => {
            let api = ping
                .get("api")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let build = ping
                .get("build")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if api != u64::from(crate::proto::API_V) {
                stale(
                    ef,
                    format!("api {api}, this gd needs api {}", crate::proto::API_V),
                )
            } else if build != source_build_id() {
                stale(
                    ef,
                    format!(
                        "bridge build {} differs from this gd's {}",
                        if build.is_empty() { "?" } else { build },
                        source_build_id()
                    ),
                )
            } else {
                Probe::Live(Box::new(Live { ef, client, ping }))
            }
        }
        Err(Error::Wire(w)) if w.code == Code::Unauthorized => stale(ef, "token rejected".into()),
        Err(e @ Error::Wire(_)) => Probe::Refused(e),
        Err(_) => Probe::Down,
    }
}

fn stale(ef: EndpointFile, reason: String) -> Probe {
    if ef.gui {
        return Probe::Refused(gui::outdated(&ef));
    }
    Probe::Stale { ef, reason }
}

/// Connect to the project's bridge, starting (or replacing a stale one) as
/// needed. Startups are serialized by the per-project startup lock.
pub fn ensure(
    project_path: &Path,
    resolve: impl FnOnce() -> Result<(Ghidra, Jdk)>,
    start: Start,
    config: &Config,
    quiet: bool,
) -> Result<Live> {
    match probe(project_path) {
        Probe::Live(l) => return Ok(*l),
        Probe::Refused(e) => return Err(e.into()),
        Probe::Stale { .. } | Probe::Down => {}
    }
    let name = project_name(project_path);
    if !start.create && !gpr_path(project_path).exists() {
        return Err(Error::hinted(
            Code::NotFound,
            format!("no project {name} ({})", crate::config::tilde(project_path)),
            ["`gd open FILE` makes one; `gd proj ls` lists them"],
        )
        .into());
    }
    // Re-probe under the lock: a sibling gd may have started (or replaced)
    // the bridge meanwhile, and only the lock holder may stop a stale one.
    with_startup_lock(project_path, config, || {
        let dir = state_dir(project_path)?;
        if live_endpoint(&dir).is_none()
            && let Some(bridge) = locks::starting(&dir)?
        {
            let what = format!("waiting for the bridge of {name}, which is starting…");
            note(quiet, &what);
            launch::await_started(&bridge, &dir, config)?;
        }
        let now = probe(project_path);
        if let Probe::Live(l) = now {
            return Ok(*l);
        }
        let (ghidra, jdk) = resolve()?;
        // One line per start: it explains the wait, nothing more.
        let compile = if compile::is_compiled(&ghidra, &jdk) {
            ""
        } else {
            "compiling and "
        };
        match now {
            Probe::Live(l) => return Ok(*l),
            Probe::Refused(e) => return Err(e.into()),
            Probe::Stale { reason, .. } => {
                let why = if reason.contains("build") {
                    "built from other sources"
                } else {
                    reason.as_str()
                };
                let what = format!("{compile}restarting the bridge for {name} ({why})…");
                note(quiet, &what);
                stop(project_path, config, true)?;
            }
            Probe::Down => {
                if let Some(lost) = unsaved::take(&dir) {
                    let died = format!("the last bridge of {name} died without saving");
                    note(false, &format!("{died}: {lost}")); // with `-q` too: nothing else says it
                }
                note(quiet, &format!("{compile}starting the bridge for {name}…"));
            }
        }
        spawn(project_path, &ghidra, &jdk, &start, config)
    })
}

/// The endpoints of the bridges whose processes are there.
#[must_use]
pub fn endpoints() -> Vec<EndpointFile> {
    let Ok(base) = state::state_base() else {
        return Vec::new();
    };
    std::fs::read_dir(base.join("bridge"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|d| live_endpoint(&d.path()))
        .collect()
}

/// What a bridge says of itself, or an error as soon as for a `ping`: no job
/// is in the way of this either.
pub fn status(ef: &EndpointFile) -> crate::Result<serde_json::Value> {
    let mut client = BridgeClient::connect(ef, PING)?;
    client.set_timeout(Some(PING));
    client.call("status", serde_json::Value::Null)
}

/// The project of a bridge that doesn't say. None for a GUI's.
#[must_use]
pub fn project_of(ef: &EndpointFile) -> Option<PathBuf> {
    Bridge::open(ef.pid).ok()??.project()
}

/// The projects in a folder, by name.
#[must_use]
pub fn projects_in(folder: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "gpr"))
        .map(|p| p.with_extension(""))
        .collect();
    out.sort();
    out
}

/// `<parent>/<name>.gpr` — the project file.
#[must_use]
pub fn gpr_path(project_path: &Path) -> PathBuf {
    let (parent, name) = split_project_path(project_path);
    parent.join(format!("{name}.gpr"))
}

/// `<project>.rep`: the directory Ghidra keeps a project in.
#[must_use]
pub fn project_files(project_path: &Path) -> PathBuf {
    let (parent, name) = split_project_path(project_path);
    parent.join(format!("{name}.rep"))
}

/// A project's programs, read from its files (no bridge): each one's path
/// in the project (`/kext`, `/libs/libc.so`), in order.
#[must_use]
pub fn project_programs(project_path: &Path) -> Vec<String> {
    let mut out: Vec<String> = programs_at(project_path).into_iter().map(|p| p.0).collect();
    out.sort();
    out
}

/// What else a project holds: archives of types, version tracking's
/// sessions, and all that is under version control.
#[must_use]
pub fn project_others(project_path: &Path) -> Vec<String> {
    let own = items_at(project_path, "idata");
    let mut out: Vec<String> = own
        .into_iter()
        .filter(|i| !i.program)
        .chain(items_at(project_path, "versioned"))
        .map(|i| i.path)
        .collect();
    out.sort();
    out
}

/// The files `program`'s database is in: `00/00000001.prp`, which names it,
/// and those in `00/~00000001.db/`.
#[must_use]
pub fn program_files(project_path: &Path, program: &str) -> Vec<PathBuf> {
    let program = program.trim_start_matches('/');
    let Some((_, prp)) = programs_at(project_path)
        .into_iter()
        .find(|(p, _)| p.trim_start_matches('/') == program)
    else {
        return Vec::new();
    };
    let stem = prp.file_stem().unwrap_or_default().to_string_lossy();
    let db = prp.with_file_name(format!("~{stem}.db"));
    let mut out: Vec<PathBuf> = std::fs::read_dir(db)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    out.push(prp);
    out
}

/// Each program's path in the project, and the file that names it.
fn programs_at(project_path: &Path) -> Vec<(String, PathBuf)> {
    items_at(project_path, "idata")
        .into_iter()
        .filter(|i| i.program)
        .map(|i| (i.path, i.prp))
        .collect()
}

/// A file of a project.
struct Item {
    /// In the project: `/libs/libc.so`.
    path: String,
    prp: PathBuf,
    program: bool,
}

/// Each file in one of a project's stores: `idata`, or `versioned`.
fn items_at(project_path: &Path, store: &str) -> Vec<Item> {
    let store = project_files(project_path).join(store);
    let mut out = Vec::new();
    for dir in std::fs::read_dir(&store).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(dir.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let p = f.path();
            if p.extension().is_none_or(|x| x != "prp") {
                continue;
            }
            let xml = std::fs::read_to_string(&p).unwrap_or_default();
            // <STATE NAME="NAME" TYPE="string" VALUE="kext" />
            let value = |key: &str| {
                let at = xml.find(&format!("NAME=\"{key}\""))?;
                let rest = &xml[at..];
                let v = rest.find("VALUE=\"")? + 7;
                let end = rest[v..].find('"')?;
                Some(xml_text(&rest[v..v + end]))
            };
            let named = value("NAME").zip(value("PARENT"));
            out.push(Item {
                program: named.is_some() && value("CONTENT_TYPE").as_deref() == Some("Program"),
                // one that can't be read is something all the same
                path: named.map_or_else(
                    || p.display().to_string(),
                    |(name, parent)| format!("{}/{name}", parent.trim_end_matches('/')),
                ),
                prp: p,
            });
        }
    }
    out
}

/// XML attribute text with its entities read back.
fn xml_text(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// A project path's folder, the current one where it has none, and name:
/// Ghidra keeps the project in `FOLDER/NAME.gpr`, `.rep` and `.lock`.
#[must_use]
pub fn split_project_path(project_path: &Path) -> (PathBuf, String) {
    let folder = match project_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = project_path.file_name().unwrap_or_default();
    (folder.to_path_buf(), name.to_string_lossy().into_owned())
}

/// A project path's name (`/p/agx` → `agx`).
#[must_use]
pub fn project_name(project_path: &Path) -> String {
    split_project_path(project_path).1
}

/// Someone has started a bridge for the project that isn't ready yet.
#[must_use]
pub fn is_starting(project_path: &Path) -> bool {
    state_dir(project_path).is_ok_and(|dir| matches!(locks::starting(&dir), Ok(Some(_))))
}

/// The bridge that serves the project, and its endpoint. One whose endpoint is
/// lost is told by the project's lock, and one that starts by its gd.
fn running(project_path: &Path, dir: &Path) -> Result<Option<(Bridge, Option<EndpointFile>)>> {
    if let Some(ef) = EndpointFile::read(&endpoint_path(dir))
        && let Some(bridge) = Bridge::of(dir, ef.pid)?
    {
        return Ok(Some((bridge, Some(ef))));
    }
    let bridge = match project_lock_holder(project_path) {
        Some(pid) => Bridge::open(pid)?,
        None => locks::starting(dir)?,
    };
    Ok(bridge.map(|b| (b, None)))
}

/// Graceful stop, the programs saved: see `stop_with`.
pub fn stop(project_path: &Path, config: &Config, quiet: bool) -> Result<()> {
    stop_with(project_path, config, quiet, true)
}

/// Stop a project's bridge: `shutdown`, which answers once its programs are
/// saved (or, not `save`, at once), then wait for it to exit. A bridge that
/// can't save says why and keeps running. One that doesn't answer, or whose
/// endpoint is lost while it still holds the project, is terminated: it
/// saves on SIGTERM, and is killed past `timeout.shutdown`. An error, too,
/// when that didn't save everything. A Ghidra GUI is left alone, which is an
/// error.
pub fn stop_with(project_path: &Path, config: &Config, quiet: bool, save: bool) -> Result<()> {
    not_in_gui(project_path)?;
    let dir = state_dir(project_path)?;
    let mut lost = None;
    if let Some((bridge, ef)) = running(project_path, &dir)? {
        let pid = bridge.pid();
        let grace = config.shutdown_timeout();
        let answered = match &ef {
            Some(ef) => {
                note(quiet, &format!("stopping bridge pid {pid}…"));
                // `shutdown` waits as long as saving takes: not on a bridge
                // that answers nothing.
                let answer = BridgeClient::connect(ef, PING).and_then(|mut c| {
                    c.ping(PING)?;
                    c.shutdown(save)
                });
                match answer {
                    // It can't save (or stop its job), and says so.
                    Err(Error::Wire(w)) if matches!(w.code, Code::Io | Code::BadState) => {
                        return Err(Error::Wire(w).into());
                    }
                    r => r.is_ok(),
                }
            }
            None => false,
        };
        let gone = if answered {
            bridge.wait_gone(grace) || {
                note(
                    quiet,
                    &format!("bridge pid {pid} does not exit: killing it"),
                );
                bridge.kill()
            }
        } else if save {
            note(
                quiet,
                &format!("terminating bridge pid {pid}, which does not answer…"),
            );
            let ended = bridge.terminate(grace);
            if !ended {
                lost = Some(format!("bridge pid {pid} did not end, and was killed"));
            } else if !saved_all(&dir, pid) {
                lost = Some(format!("bridge pid {pid} ended with changes unsaved"));
            }
            ended || bridge.kill()
        } else {
            bridge.kill()
        };
        if !gone {
            return Err(anyhow!(
                "bridge pid {pid} still running after stop; kill it manually"
            ));
        }
    }
    clean_up(&dir, project_path)?;
    if !save {
        unsaved::drop(&dir); // on purpose, also where it was killed for it
    }
    let Some(how) = lost else { return Ok(()) };
    let what = unsaved::take(&dir)
        .unwrap_or_else(|| "what was written since the last save may be lost".into());
    Err(Error::hinted(
        Code::Io,
        format!("{how}: {what}"),
        [
            "the next command starts another bridge, on the last save".to_string(),
            format!(
                "its log: {}",
                crate::config::tilde(&state::bridge_log_path(&dir))
            ),
        ],
    )
    .into())
}

/// Whether the bridge `pid`, which ended on SIGTERM, saved its programs:
/// its last act is to remove its endpoint, and it logs what it can't save.
fn saved_all(dir: &Path, pid: u32) -> bool {
    let log = std::fs::read(state::bridge_log_path(dir)).unwrap_or_default();
    let unsaved = String::from_utf8_lossy(&log).contains("bridge: not everything is saved");
    !unsaved && EndpointFile::read(&endpoint_path(dir)).is_none_or(|ef| ef.pid != pid)
}

/// An error for a path Ghidra refuses, said before a JVM starts for it.
pub fn check_project_path(project_path: &Path) -> Result<()> {
    let Some(part) = crate::config::refused_part(project_path) else {
        return Ok(());
    };
    Err(Error::hinted(
        Code::BadArgs,
        format!(
            "Ghidra refuses a project path with a part starting with '.': {} in {}",
            part.display(),
            project_path.display()
        ),
        ["`gd cfg set projects_dir DIR` picks another place"],
    )
    .into())
}

/// How a newly spawned bridge starts.
#[derive(Debug, Clone, Default)]
pub struct Start {
    /// Program to open first (else the first one in the project root).
    pub program: Option<String>,
    /// Create the project when it does not exist (`gd open`).
    pub create: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_path_is_a_folder_and_a_name() {
        for (path, folder, name) in [
            ("/p/agx", "/p", "agx"),
            ("store/agx", "store", "agx"),
            ("agx", ".", "agx"),
            ("./agx", ".", "agx"),
            ("/agx", "/", "agx"),
            ("/p/a.b", "/p", "a.b"),
            ("/p/agx/", "/p", "agx"),
        ] {
            let split = split_project_path(Path::new(path));
            assert_eq!(split, (folder.into(), name.to_string()), "{path}");
            assert_eq!(project_name(Path::new(path)), name);
        }
        assert_eq!(gpr_path(Path::new("agx")), Path::new("./agx.gpr"));
        assert_eq!(gpr_path(Path::new("/p/a.b")), Path::new("/p/a.b.gpr"));
    }

    #[test]
    fn a_path_ghidra_refuses_is_an_error_first() {
        assert!(check_project_path(Path::new("../store/agx.v2")).is_ok());
        let e = check_project_path(Path::new("/h/.cache/gd/agx")).unwrap_err();
        let Some(Error::Wire(e)) = e.downcast_ref() else {
            panic!("{e:?}");
        };
        assert_eq!(e.code, Code::BadArgs);
        assert_eq!(
            e.msg,
            "Ghidra refuses a project path with a part starting with '.': .cache in /h/.cache/gd/agx"
        );
        assert_eq!(
            e.hints,
            ["`gd cfg set projects_dir DIR` picks another place"]
        );
    }

    #[test]
    fn a_folders_projects_are_its_gpr_files() {
        let d = tempfile::tempdir().unwrap();
        for f in ["b.gpr", "a.v2.gpr", "a.v2.lock", "c.rep", "gpr"] {
            std::fs::write(d.path().join(f), "").unwrap();
        }
        let found = projects_in(d.path());
        assert_eq!(found, [d.path().join("a.v2"), d.path().join("b")]);
        assert!(projects_in(&d.path().join("none")).is_empty());
    }
}
