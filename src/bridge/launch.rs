//! Spawning the bridge JVM and waiting for it to become ready.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use super::compile::{ensure_compiled, source_build_id};
use super::gui::locked_tips;
use super::locks::{cleanup_endpoint_files, holder_name, project_lock_holder, set_starting};
use super::process::{Bridge, Process, Started, process_is_bridge};
use super::state::{
    bridge_log_path, endpoint_path, indent, log_tail, open_private_append, private_dir, state_dir,
};
use super::{Live, MAIN_CLASS, PING, Start, split_project_path};
use crate::client::BridgeClient;
use crate::config::{Config, tilde};
use crate::error::{Code, Error};
use crate::ghidra::{Ghidra, Jdk};
use crate::transport::EndpointFile;
use crate::wait::Deadline;

/// How often a new bridge's endpoint file is looked for.
const LOOK: Duration = Duration::from_millis(20);
/// How long a bridge that takes too long gets to end by itself.
const ASKED: Duration = Duration::from_secs(2);

/// Why a new bridge isn't ready.
#[derive(Debug, PartialEq, Eq)]
enum NotReady {
    Exited,
    TimeUp,
}

/// Wait until the bridge that `jvm` is to be is ready: it listens, which its
/// endpoint file says, and answers a ping. That connection is the one to use.
fn wait_ready(jvm: &Process, endpoint: &Path, until: Deadline) -> Result<Live, NotReady> {
    loop {
        if let Some(live) = ask(jvm, endpoint, until) {
            return Ok(live);
        }
        // Its exit ends the pause.
        if jvm.gone_by(until.or_after(LOOK)) {
            return Err(NotReady::Exited);
        }
        if until.passed() {
            return Err(NotReady::TimeUp);
        }
    }
}

/// One attempt. An endpoint of another process, a Ghidra GUI that has just
/// opened the project, is not the new bridge's.
fn ask(jvm: &Process, endpoint: &Path, until: Deadline) -> Option<Live> {
    let ef = EndpointFile::read(endpoint).filter(|ef| ef.pid == jvm.pid())?;
    let mut client = BridgeClient::connect(&ef, Duration::ZERO).ok()?;
    let time = until.or_after(PING).left().unwrap_or(PING);
    let ping = client.ping(time).ok()?;
    Some(Live { ef, client, ping })
}

/// Wait for the bridge a gd started that was killed before it was ready, as
/// long as that gd would have: ready it is found as any other. One that
/// exits is none, one that takes longer is ended, which is an error.
pub fn await_started(bridge: &Bridge, dir: &Path, config: &Config) -> Result<()> {
    let limit = config.launch_timeout();
    let ready = wait_ready(
        bridge.process(),
        &endpoint_path(dir),
        Deadline::after(limit),
    );
    if matches!(ready, Err(NotReady::TimeUp)) {
        let _ = bridge.terminate(Some(ASKED)) || bridge.kill();
        return Err(not_ready(&time_up(limit), &bridge_log_path(dir), ""));
    }
    Ok(())
}

fn time_up(limit: Option<Duration>) -> String {
    format!("bridge not ready within {:?}", limit.unwrap_or_default())
}

/// The error of a launch that failed: how, and what the log says of it.
fn not_ready(how: &str, log: &Path, more: &str) -> anyhow::Error {
    let tail = log_tail(log, 15);
    let err = anyhow!(
        "{how}\n  bridge log: {}\n  last lines:\n{}{more}",
        log.display(),
        indent(&tail, 4),
    );
    let hint = failure_hint(&tail);
    if hint.is_empty() {
        return err;
    }
    err.context(hint)
}

/// Spawn the bridge. Blocks until ready or failure (failure includes the
/// tail of `bridge.log` for diagnosis). Returns the connection that passed
/// the readiness ping.
pub fn spawn(
    project_path: &Path,
    ghidra: &Ghidra,
    jdk: &Jdk,
    start: &Start,
    config: &Config,
) -> Result<Live> {
    let dir = state_dir(project_path)?;
    private_dir(&dir)?;
    let module = ensure_compiled(ghidra, jdk)?;

    // Another Ghidra (GUI or a bridge whose endpoint vanished) holding the
    // project lock would make the bridge fail after a long JVM start — or,
    // worse, we would delete its live lock. Fail fast instead.
    if let Some(pid) = project_lock_holder(project_path) {
        let tips = if process_is_bridge(pid) {
            vec!["an orphaned gd bridge holds it: `gd close` stops it".into()]
        } else {
            locked_tips(pid, ghidra)
        };
        return Err(Error::hinted(
            Code::BadState,
            format!(
                "project {} is locked by {}",
                tilde(project_path),
                holder_name(pid)
            ),
            tips,
        )
        .into());
    }
    // Clean stale state from previous runs (the lock is not held).
    cleanup_endpoint_files(&dir, project_path)?;
    if start.create {
        let (folder, _) = split_project_path(project_path);
        std::fs::create_dir_all(&folder).with_context(|| format!("create {}", folder.display()))?;
    }

    let mut cmd = launch_command(ghidra, jdk, &module)?;
    let app_log = app_log_mark();
    cmd.arg(MAIN_CLASS).arg(&dir).arg(project_path);
    if start.create {
        cmd.arg("--create");
    }
    if let Some(p) = &start.program {
        cmd.arg("--program").arg(p);
    }
    cmd.arg("--build").arg(source_build_id());
    cmd.stdin(Stdio::null());

    // JVM stdout/stderr go straight to bridge.log (owner-only): no drain
    // threads, and the log keeps filling after this `gd` exits. Each start
    // has its own; the one before stays as `bridge.log.1`.
    let log_path = bridge_log_path(&dir);
    let _ = std::fs::rename(&log_path, dir.join("bridge.log.1"));
    let log = open_private_append(&log_path)?;
    cmd.stdout(Stdio::from(log.try_clone().context("clone bridge.log")?));
    cmd.stderr(Stdio::from(log));

    let limit = config.launch_timeout();
    let until = Deadline::after(limit);
    let jvm = Started::spawn(&mut cmd)
        .with_context(|| format!("failed to spawn {}", jdk.home.join("bin/java").display()))?;
    // Unwritten, only this gd waits for it.
    let _ = set_starting(&dir, Some(jvm.process().pid()));
    let ready = wait_ready(jvm.process(), &endpoint_path(&dir), until);
    let status = if ready.is_err() { jvm.end() } else { None };
    let _ = set_starting(&dir, None);
    let why = match ready {
        Ok(live) => return Ok(live),
        Err(why) => why,
    };
    // The launch failed: that is what to report, whatever else does.
    let _ = cleanup_endpoint_files(&dir, project_path);
    let msg = match why {
        NotReady::Exited => {
            let how = status.map_or(String::new(), |s| format!(" ({s})"));
            format!("the bridge JVM exited before it became ready{how}")
        }
        NotReady::TimeUp => time_up(limit),
    };

    // When the bridge log is sparse (JVM died before Ghidra logging
    // initialized), append the Ghidra application log tail — that is where
    // the real error line is.
    let mut extra = String::new();
    if log_tail(&log_path, 8).lines().count() < 8
        && let Some(app_log) = app_log_since(app_log.as_ref())
    {
        extra = format!("\n  ghidra application log (this launch):\n{app_log}");
    }
    Err(not_ready(&msg, &log_path, &extra))
}

fn failure_hint(log_tail: &str) -> String {
    if log_tail.contains("LockException") || log_tail.contains("Unable to lock project") {
        "project lock held by another Ghidra session (or stale) — close it or run `gd doctor --clear-stale`"
            .to_string()
    } else if log_tail.contains("ClassNotFoundException")
        || log_tail.contains("is not a launchable")
    {
        "bridge classes failed to load — check the bridge log above".to_string()
    } else {
        String::new()
    }
}

/// `java <Ghidra's VM args> … -cp Utility.jar ghidra.Ghidra`: what
/// `analyzeHeadless` → `launch.sh` runs, minus bash. The VM args come from
/// Ghidra's LaunchSupport (`support/launch.properties`); heap and GC
/// settings mirror `analyzeHeadless` (`GHIDRA_HEADLESS_MAXMEM`,
/// `GHIDRA_MAXMEM`, `GHIDRA_JAVA_OPTIONS`, `GHIDRA_HEADLESS_JAVA_OPTIONS`),
/// but for its default heap (`heap`). `module` holds the bridge classes as a
/// Ghidra module (`-Dghidra.external.modules`), so Ghidra's class loader
/// loads them.
fn launch_command(ghidra: &Ghidra, jdk: &Jdk, module: &Path) -> Result<Command> {
    let java = jdk.home.join("bin/java");
    let out = Command::new(&java)
        .arg("-cp")
        .arg(ghidra.dir.join("support/LaunchSupport.jar"))
        .arg("LaunchSupport")
        .arg(&ghidra.dir)
        .arg("-vmargs")
        .stdin(Stdio::null())
        .output()
        .context("run Ghidra's LaunchSupport")?;
    if !out.status.success() {
        return Err(anyhow!(
            "Ghidra's LaunchSupport -vmargs failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let maxmem = env("GHIDRA_HEADLESS_MAXMEM")
        .or_else(|| env("GHIDRA_MAXMEM"))
        .unwrap_or_else(|| {
            let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
            let mb = heap(&read("/proc/meminfo"), &read("/sys/fs/cgroup/memory.max"));
            format!("{mb}M")
        });
    let mut cmd = Command::new(&java);
    // launch.properties lines end in CRLF.
    cmd.args(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty()),
    )
    .arg(format!("-Xmx{maxmem}"))
    .args([
        "-XX:ParallelGCThreads=2",
        "-XX:CICompilerCount=2",
        // Ghidra turns class data sharing off for the warning its class
        // loader gets; the JDK's own classes still load from the archive.
        "-Xshare:auto",
        "-Xlog:cds=off",
        "-Djava.awt.headless=true",
    ]);
    for k in ["GHIDRA_JAVA_OPTIONS", "GHIDRA_HEADLESS_JAVA_OPTIONS"] {
        cmd.args(
            env(k)
                .iter()
                .flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>()),
        );
    }
    // A relative XDG path is invalid (XDG spec): gd ignores it
    // (config::xdg), and Ghidra would refuse to start on it.
    for k in relative_xdg(|k| std::env::var_os(k)) {
        cmd.env_remove(k);
    }
    cmd.arg(format!("-Dghidra.external.modules={}", module.display()))
        .arg("-cp")
        .arg(ghidra.dir.join("Ghidra/Framework/Utility/lib/Utility.jar"))
        .arg("ghidra.Ghidra");
    // not the caller's folder, which the bridge outlives
    cmd.current_dir("/");
    Ok(cmd)
}

/// The bridge's heap in MB, when the environment doesn't say: a quarter of
/// the machine's memory, as Ghidra's GUI takes, but 2 GB at least, which is
/// what `analyzeHeadless` always takes, and 8 at most. Analysis reads
/// functions on every core at once: on 16, a DLL of 7 MB needs more than 2.
fn heap(meminfo: &str, cgroup: &str) -> u64 {
    let all = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .map_or(0, |kb| kb >> 10);
    // a container's own limit, or `max`
    let limit = cgroup.trim().parse::<u64>().map_or(all, |b| b >> 20);
    (all.min(limit) / 4).clamp(2048, 8192)
}

/// The XDG variables set to a relative path.
fn relative_xdg(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Vec<&'static str> {
    [
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
    ]
    .into_iter()
    .filter(|k| get(k).is_some_and(|v| !Path::new(&v).is_absolute()))
    .collect()
}

/// Ghidra's application log (`~/.config/ghidra/ghidra_<ver>/
/// application.log`), where most framework errors go: the newest one.
fn app_log() -> Option<PathBuf> {
    let base = crate::config::ghidra_settings_dir()?;
    std::fs::read_dir(&base)
        .ok()?
        .flatten()
        .map(|e| e.path().join("application.log"))
        .filter_map(|log| Some((log.metadata().ok()?.modified().ok()?, log)))
        .max_by_key(|(t, _)| *t)
        .map(|(_, log)| log)
}

/// The application log and its length before a launch: every Ghidra on
/// the machine appends to it, so only what follows is that launch's.
fn app_log_mark() -> Option<(PathBuf, u64)> {
    let log = app_log()?;
    let len = log.metadata().ok()?.len();
    Some((log, len))
}

/// The last lines a launch added to the application log, indented; none
/// when it added nothing.
fn app_log_since(mark: Option<&(PathBuf, u64)>) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let (path, from) = match mark {
        Some((p, n)) => (p.clone(), *n),
        None => (app_log()?, 0),
    };
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(from)).ok()?;
    let mut text = String::new();
    f.read_to_string(&mut text).ok()?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    Some(indent(
        &lines[lines.len().saturating_sub(12)..].join("\n"),
        4,
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    use serde_json::json;

    use super::super::process::tests::shell;
    use super::*;

    const MOMENT: Duration = Duration::from_millis(50);
    /// Longer than any of this takes.
    const LONG: Duration = Duration::from_secs(20);

    /// A process to wait for, and the folder of its endpoint file.
    fn starts(first: &str) -> (Started, tempfile::TempDir) {
        let jvm = Started::spawn(&mut shell(first, &[])).unwrap();
        (jvm, tempfile::tempdir().unwrap())
    }

    /// Write the endpoint file, whole at once as the bridge does.
    fn publish(dir: &Path, pid: u32) {
        let ef = json!({"pid": pid, "api": 11, "socket": dir.join("s")});
        std::fs::write(dir.join("new"), ef.to_string()).unwrap();
        std::fs::rename(dir.join("new"), dir.join("endpoint")).unwrap();
    }

    fn wait(jvm: &Started, dir: &Path, limit: Option<Duration>) -> Result<Live, NotReady> {
        let until = Deadline::after(limit);
        wait_ready(jvm.process(), &dir.join("endpoint"), until)
    }

    #[test]
    fn a_bridge_is_ready_when_it_answers() {
        let (jvm, d) = starts("");
        let (dir, pid) = (d.path().to_path_buf(), jvm.process().pid());
        let bridge = std::thread::spawn(move || {
            std::thread::sleep(MOMENT);
            let l = UnixListener::bind(dir.join("s")).unwrap();
            publish(&dir, pid);
            // one connection for the ping and what follows
            let s = l.accept().unwrap().0;
            for line in BufReader::new(&s).lines() {
                let r: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
                let reply = json!({"id": r["id"], "ok": true, "data": {"cmd": r["cmd"]}});
                (&s).write_all(format!("{reply}\n").as_bytes()).unwrap();
            }
        });
        let mut live = wait(&jvm, d.path(), None).ok().unwrap();
        assert_eq!((live.ef.pid, &live.ping), (pid, &json!({"cmd": "ping"})));
        assert_eq!(
            live.client.call("status", json!({})).unwrap()["cmd"],
            "status"
        );
        drop(live);
        bridge.join().unwrap();
        jvm.end().unwrap();
    }

    #[test]
    fn a_bridge_that_exits_is_noticed_at_once() {
        let (jvm, d) = starts("exit 3;");
        let t = Instant::now();
        assert_eq!(wait(&jvm, d.path(), None).err(), Some(NotReady::Exited));
        assert!(t.elapsed() < LONG);
        assert_eq!(jvm.end().unwrap().code(), Some(3));
    }

    #[test]
    fn a_wait_has_its_limit() {
        let (jvm, d) = starts("");
        let t = Instant::now();
        let e = wait(&jvm, d.path(), Some(MOMENT)).err();
        assert_eq!(e, Some(NotReady::TimeUp));
        assert!(t.elapsed() >= MOMENT);
        // also one that listens and says nothing
        let _silent = UnixListener::bind(d.path().join("s")).unwrap();
        publish(d.path(), jvm.process().pid());
        let e = wait(&jvm, d.path(), Some(MOMENT)).err();
        assert_eq!(e, Some(NotReady::TimeUp));
        assert!(t.elapsed() < PING);
        jvm.end().unwrap();
    }

    #[test]
    fn another_processs_endpoint_is_not_the_new_ones() {
        let (jvm, d) = starts("");
        let gui = UnixListener::bind(d.path().join("s")).unwrap();
        gui.set_nonblocking(true).unwrap();
        publish(d.path(), std::process::id());
        let e = wait(&jvm, d.path(), Some(MOMENT)).err();
        assert_eq!(e, Some(NotReady::TimeUp));
        assert!(gui.accept().is_err(), "nobody asked it");
        jvm.end().unwrap();
    }

    #[test]
    fn the_heap_is_by_the_machines_memory() {
        let has = |gb: u64| format!("MemTotal:  {} kB\nMemFree: 1 kB\n", gb << 20);
        assert_eq!(heap(&has(4), ""), 2048);
        assert_eq!(heap(&has(16), "max\n"), 4096);
        assert_eq!(heap(&has(64), "max\n"), 8192);
        assert_eq!(heap(&has(64), "12884901888\n"), 3072, "a container's");
        assert_eq!(heap("", ""), 2048);
    }

    #[test]
    fn relative_xdg_paths_are_dropped() {
        let env = |k: &str| match k {
            "XDG_CONFIG_HOME" => Some("target/qa/xdg".into()),
            "XDG_STATE_HOME" => Some("/abs/state".into()),
            _ => None,
        };
        assert_eq!(relative_xdg(env), vec!["XDG_CONFIG_HOME"]);
    }

    #[test]
    fn app_log_tail_is_this_launch_only() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("application.log");
        std::fs::write(&log, "other session: Opening project g15c\n").unwrap();
        let mark = (log.clone(), log.metadata().unwrap().len());
        assert_eq!(app_log_since(Some(&mark)), None, "nothing new");
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        std::io::Write::write_all(&mut f, b"ERROR this launch\n").unwrap();
        let tail = app_log_since(Some(&mark)).unwrap();
        assert!(
            tail.contains("this launch") && !tail.contains("g15c"),
            "{tail}"
        );
    }
}
