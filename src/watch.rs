//! A bridge call in the foreground: Ctrl-C (or SIGHUP) cancels its job —
//! else the bridge keeps the program lane busy with it after gd exits — and
//! on a terminal one status line on stderr shows the job's progress, or the
//! job it waits behind.
//!
//! SIGTERM is what `timeout 60 gd …` sends. An import or an analysis then
//! goes on without gd (`Alone`), or the next one under the same `timeout`
//! would start over, for ever. Any other job is cancelled, as by Ctrl-C.
//!
//! One watcher thread per process, started with the first call, polls a
//! shared slot: each call only records itself there (no thread or signal
//! setup per call). After a second it asks the bridge for `jobs` on a
//! second connection (control commands answer while the lane works), so
//! quick calls never draw anything.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use crate::client::{BridgeClient, Sibling};
use crate::error::exitcode::INTERRUPTED as INTERRUPTED_STATUS;
use crate::notes::put;

/// What the signals so far ask for: nothing, that gd ends, or that its job
/// does too.
static ASKED: AtomicU8 = AtomicU8::new(0);
const LEAVE: u8 = 1;
const STOP: u8 = 2;
/// Set once the job was told to stop.
static CANCELLED: AtomicBool = AtomicBool::new(false);

const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

extern "C" fn on_signal(sig: libc::c_int) {
    let asks = if sig == libc::SIGTERM { LEAVE } else { STOP };
    if ASKED.fetch_max(asks, Ordering::SeqCst) != 0 && CANCELLED.load(Ordering::SeqCst) {
        // A second signal: leave now. Not before the cancel is sent, or the
        // job runs on (`timeout` signals twice, at once).
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(INTERRUPTED_STATUS) };
    }
}

/// A stop signal arrived: no new call should start.
pub fn interrupted() -> bool {
    ASKED.load(Ordering::SeqCst) != 0
}

/// First status line after this long; polls after that.
const FIRST: Duration = Duration::from_millis(1000);
const EVERY: Duration = Duration::from_millis(500);
/// How often the watcher looks at the slot (and at a signal).
const TICK: Duration = Duration::from_millis(100);
/// How long a signal waits for a call that ended, or is ending, to be told
/// of: what it wrote is done, and gd says so.
const GRACE: Duration = Duration::from_secs(1);

/// The call in flight, as the watcher sees it.
struct Call {
    cmd: String,
    since: Instant,
    show: bool,
    sibling: Sibling,
    alone: Option<Alone>,
    /// The job that goes on without gd.
    left: Option<u64>,
}

/// A job that can go on without gd: what it makes is in the project.
struct Alone {
    /// gd's wait for the reply ends when this is shut down.
    wait: UnixStream,
    /// It reads a copy gd made and deletes: not before that is read.
    copy: bool,
}

impl Alone {
    fn of(client: &BridgeClient, cmd: &str, args: &Json) -> Option<Self> {
        let copy = match cmd {
            "analyze" => false,
            "import" => args["path"] != args["origin"],
            _ => return None,
        };
        let wait = client.stream().ok()?;
        Some(Self { wait, copy })
    }

    /// It can from now on.
    fn can(&self, job: &Json) -> bool {
        !self.copy || job["loaded"] == true
    }
}

#[derive(Default)]
struct Slot {
    /// Bumped per call: tells a finished call from the next one.
    generation: u64,
    call: Option<Call>,
    /// A status line is on the screen.
    shown: bool,
}

static SLOT: OnceLock<Mutex<Slot>> = OnceLock::new();

fn slot() -> MutexGuard<'static, Slot> {
    SLOT.get_or_init(start_watcher)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The signal handlers (for the process's lifetime: between calls the
/// watcher exits as the default action would) and the watcher thread.
fn start_watcher() -> Mutex<Slot> {
    for sig in SIGNALS {
        // SAFETY: a plain handler that only touches an atomic (and _exit).
        // SA_RESTART keeps the main thread's blocking read going: the
        // bridge's reply to the cancel ends the call.
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            act.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut act.sa_mask);
            libc::sigaction(sig, &act, std::ptr::null_mut());
        }
    }
    let _ = std::thread::Builder::new().name("watch".into()).spawn(run);
    Mutex::new(Slot::default())
}

/// Guard for one call: recorded on start, cleared (with its status line)
/// on drop.
pub struct Watch {
    generation: u64,
}

impl Watch {
    /// Watch `cmd`, about to be sent by `client`. `show`: draw the line.
    pub fn start(client: &BridgeClient, cmd: &str, args: &Json, show: bool) -> Self {
        let alone = Alone::of(client, cmd, args);
        let mut s = slot();
        s.generation += 1;
        s.call = Some(Call {
            cmd: cmd.to_string(),
            since: Instant::now(),
            show,
            sibling: client.sibling_args(),
            alone,
            left: None,
        });
        Self {
            generation: s.generation,
        }
    }

    /// The job, if it goes on without gd.
    #[must_use]
    pub fn left(&self) -> Option<u64> {
        let s = slot();
        let call = s.call.as_ref().filter(|_| s.generation == self.generation);
        call.and_then(|c| c.left)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut s = slot();
        if s.generation == self.generation {
            s.call = None;
        }
        if s.shown {
            put("\r\x1b[K");
            s.shown = false;
        }
    }
}

fn run() {
    let me = crate::client::client_id();
    let mut conn: Option<(PathBuf, BridgeClient)> = None;
    let (mut seen, mut next, mut cancelled) = (0u64, FIRST, 0u64);
    // Since when a signal is there with no call; and with one that has no
    // job, as when its answer is on the way.
    let (mut idle, mut jobless) = (None, None);
    let over =
        |since: &mut Option<Instant>| since.get_or_insert_with(Instant::now).elapsed() >= GRACE;
    loop {
        std::thread::sleep(TICK);
        let asked = ASKED.load(Ordering::SeqCst);
        let stop = asked != 0;
        let (generation, cmd, since, show, sibling) = {
            let s = slot();
            match &s.call {
                Some(c) => (
                    s.generation,
                    c.cmd.clone(),
                    c.since,
                    c.show,
                    c.sibling.clone(),
                ),
                // Between calls a signal ends the process, as by default.
                // SAFETY: plain process exit.
                None if stop && over(&mut idle) => unsafe { libc::_exit(INTERRUPTED_STATUS) },
                None => continue,
            }
        };
        idle = None;
        if generation != seen {
            (seen, next, jobless) = (generation, FIRST, None);
        }
        let cancel = stop && cancelled != generation;
        if !cancel && !(show && since.elapsed() >= next) {
            continue;
        }
        next = since.elapsed() + EVERY;
        // One connection per bridge, kept across calls.
        if conn.as_ref().is_none_or(|(p, _)| *p != sibling.socket) {
            conn = sibling.connect().ok().map(|c| (sibling.socket.clone(), c));
        }
        let jobs = conn
            .as_mut()
            .and_then(|(_, c)| c.call("jobs", Json::Null).ok());
        let job = jobs.as_ref().and_then(|j| ours(j, &me));
        let mut s = slot();
        if s.generation != generation || s.call.is_none() {
            continue; // that call ended meanwhile
        }
        if cancel {
            let (Some((_, c)), Some(job)) = (conn.as_mut(), job) else {
                // Nothing to cancel by id: not there yet, or done and its
                // answer on the way.
                if over(&mut jobless) {
                    put(&format!(
                        "[gd] interrupted: whether {cmd} was done isn't known\n"
                    ));
                    // SAFETY: plain process exit.
                    unsafe { libc::_exit(INTERRUPTED_STATUS) };
                }
                continue;
            };
            jobless = None;
            if asked == LEAVE
                && job.view["state"] == "running"
                && let Some(call) = &mut s.call
                && let Some(alone) = &call.alone
            {
                if alone.can(&job.view) {
                    call.left = Some(job.id);
                    let _ = alone.wait.shutdown(Shutdown::Both);
                    cancelled = generation;
                }
                continue;
            }
            cancelled = generation;
            // Over our own status line on a terminal; plain text elsewhere.
            let clear = if show { "\r\x1b[K" } else { "" };
            let behind = job.ahead.as_ref().map_or(String::new(), |a| {
                let doing = doing(a).map_or(String::new(), |d| format!(": {d}"));
                format!(", which waits for job {}{doing}", named(a))
            });
            put(&format!(
                "{clear}[gd] cancelling job {} ({cmd}){}…\n",
                job.id,
                crate::render::printable(&behind)
            ));
            s.shown = false;
            drop(s);
            let _ = c.call("cancel", json!({ "job_id": job.id }));
            CANCELLED.store(true, Ordering::SeqCst);
            continue;
        }
        let line = status_line(&cmd, job.as_ref(), since.elapsed());
        put(&format!(
            "\r\x1b[K{}",
            clip(&crate::render::printable(&line), stderr_width())
        ));
        s.shown = true;
    }
}

/// This process's job in a `jobs` reply: queued (then `ahead` is the running
/// one) or running. One call at a time, so there is one at most.
struct Ours {
    id: u64,
    view: Json,
    ahead: Option<Json>,
}

fn ours(jobs: &Json, me: &str) -> Option<Ours> {
    let is_mine = |j: &&Json| j.get("from").and_then(Json::as_str) == Some(me);
    let active = jobs.get("active").filter(|j| j.is_object());
    let queued = jobs
        .get("queue")
        .and_then(Json::as_array)
        .and_then(|q| q.iter().find(is_mine));
    let (view, ahead) = match queued {
        Some(q) => (q, active.cloned()),
        None => (active.filter(is_mine)?, None),
    };
    Some(Ours {
        id: view.get("id").and_then(Json::as_u64)?,
        view: view.clone(),
        ahead,
    })
}

fn status_line(cmd: &str, job: Option<&Ours>, elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    let Some(job) = job else {
        return format!("[gd] {cmd}… {secs}s");
    };
    if let Some(a) = &job.ahead {
        return format!(
            "[gd] {cmd}: waiting for job {} to finish… {secs}s",
            named(a)
        );
    }
    let mut line = format!("[gd] {cmd}");
    if let Some(doing) = doing(&job.view) {
        line.push_str(if doing.starts_with(char::is_numeric) {
            " "
        } else {
            ": "
        });
        line.push_str(&doing);
    }
    line.push_str(&format!(" {secs}s"));
    line
}

/// `7 (decompile)`
fn named(job: &Json) -> String {
    let id = job["id"].as_u64().unwrap_or(0);
    format!("{id} ({})", job["cmd"].as_str().unwrap_or("?"))
}

/// What a job (as the bridge shows it) is at: its message and how far it is.
pub fn doing(job: &Json) -> Option<String> {
    let n = |k: &str| job.get(k).and_then(Json::as_u64);
    let message = job.get("message").and_then(Json::as_str).unwrap_or("");
    let mut out = message.to_string();
    if let (Some(p), Some(m)) = (n("progress"), n("maximum").filter(|&m| m > 0)) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&format!("{}%", p.min(m) * 100 / m));
    }
    (!out.is_empty()).then_some(out)
}

/// Keep the line on one row (a wrapped line cannot be redrawn in place).
fn clip(s: &str, width: usize) -> String {
    let w = width.saturating_sub(1).max(20);
    if s.chars().count() <= w {
        return s.to_string();
    }
    let mut out: String = s.chars().take(w - 1).collect();
    out.push('…');
    out
}

fn stderr_width() -> usize {
    // SAFETY: TIOCGWINSZ writes one winsize for a terminal descriptor.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if r == 0 && ws.ws_col > 0 {
        usize::from(ws.ws_col)
    } else {
        80
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ours_is_the_job_this_process_asked_for() {
        let jobs = json!({
            "active": {"id": 7, "cmd": "decompile", "from": "gd-1", "message": "x"},
            "queue": [
                {"id": 8, "cmd": "decompile", "from": "gd-2"},
                {"id": 9, "cmd": "decompile", "from": "gd-3"}
            ]
        });
        let o = ours(&jobs, "gd-2").unwrap();
        assert_eq!(o.id, 8);
        let line = status_line("decompile", Some(&o), Duration::from_secs(3));
        assert_eq!(
            line,
            "[gd] decompile: waiting for job 7 (decompile) to finish… 3s"
        );
        assert_eq!(ours(&jobs, "gd-1").unwrap().id, 7);
        assert_eq!(named(&o.ahead.unwrap()), "7 (decompile)");
        assert!(ours(&jobs, "gd-4").is_none(), "another client's job");
    }

    #[test]
    fn status_line_shows_message_and_percent() {
        let jobs = json!({"active": {"id": 3, "cmd": "import", "from": "gd-1", "message": "Decompiler Parameter ID",
                          "progress": 50, "maximum": 200}});
        let o = ours(&jobs, "gd-1").unwrap();
        assert_eq!(
            status_line("import", Some(&o), Duration::from_secs(12)),
            "[gd] import: Decompiler Parameter ID 25% 12s"
        );
        assert_eq!(clip(&"x".repeat(100), 40).chars().count(), 39);
    }
}
