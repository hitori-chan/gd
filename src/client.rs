//! Bridge client: one persistent connection, id-matched round trips.
//!
//! Commands are plain `call(cmd, args)`; the read timeout comes from the
//! command (`is_long`), resolved once per session from the config.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::Value as Json;

use crate::config::Config;
use crate::error::{Code, Error, Result, WireError};
use crate::proto::Request;
use crate::transport::{Conn, EndpointFile};

/// Client for one bridge (one connection for the whole CLI invocation).
pub struct BridgeClient {
    conn: Conn,
    /// The bridge socket, kept to reconnect after a poisoned round trip.
    socket: PathBuf,
    /// Endpoint token sent with every request.
    token: Option<String>,
    /// Program every request targets (`-d`); None = the bridge's
    /// current program.
    program: Option<String>,
    /// What the bridge's notes are about, when it isn't `-d`'s program.
    about: Option<String>,
    next_id: u64,
    /// A round trip failed mid-flight (timeout/IO): the stream may still
    /// carry that response, so the next call reconnects first.
    poisoned: bool,
    /// `-v`: per-round-trip timing on stderr.
    verbose: bool,
    /// `-q`: the bridge's `notes` are not printed.
    quiet: bool,
    /// Read timeouts: short commands, and long ones (`is_long`).
    short: Option<Duration>,
    long: Option<Duration>,
    /// Reconnect retry budget (`timeout.connect`).
    connect: Duration,
    /// Watch calls (a signal ends them); `Some(true)` also draws a
    /// status line. None: no watch (a watcher's own connection).
    watch: Option<bool>,
}

/// What a second connection to the same bridge needs.
#[derive(Clone)]
pub struct Sibling {
    pub socket: PathBuf,
    token: Option<String>,
}

impl Sibling {
    /// Connect (briefly: the bridge is up).
    pub fn connect(&self) -> Result<BridgeClient> {
        let (socket, token) = (self.socket.clone(), self.token.clone());
        let mut c = BridgeClient::at(socket, token, Duration::from_secs(2))?;
        // Control commands answer at once; never hang the watcher.
        c.short = Some(Duration::from_secs(5));
        Ok(c)
    }
}

/// This process, as its requests name it: how the watcher tells its job from
/// another client's running the same command.
#[must_use]
pub fn client_id() -> String {
    format!("gd-{}", std::process::id())
}

/// Commands whose run time scales with the program or the input: no read
/// timeout unless `timeout.call` is set explicitly.
fn is_long(cmd: &str) -> bool {
    matches!(
        cmd,
        "import"
            | "analyze"
            | "save"
            | "decompile"
            | "decompile_multi"
            | "variables"
            | "var_rename"
            | "var_retype"
            | "var_comment"
            | "annotations"
            | "fingerprints"
            | "script_compile"
            | "script_run"
            | "java"
            | "find_string"
            | "find_bytes"
            | "find_constant"
            | "find_instruction"
            | "find_calls"
            | "find_c"
            | "class_fields"
            | "external_methods"
            | "symbol_copy"
            | "memory_refs"
            | "xrefs_to"
            | "find_crypto"
            | "function_create"
            | "graph_calls"
            | "patch_asm"
            | "patch_nop"
            | "patch_export"
    )
}

impl BridgeClient {
    /// Connect to the bridge described by an endpoint file. `deadline`
    /// bounds the transient-failure retry (bridge (re)starting).
    pub fn connect(ef: &EndpointFile, deadline: Duration) -> Result<Self> {
        Self::at(ef.socket.clone(), ef.token.clone(), deadline)
    }

    fn at(socket: PathBuf, token: Option<String>, deadline: Duration) -> Result<Self> {
        Ok(Self {
            conn: Conn::connect(&socket, deadline)?,
            socket,
            token,
            program: None,
            about: None,
            next_id: 0,
            poisoned: false,
            verbose: false,
            quiet: false,
            short: Some(Duration::from_secs(300)),
            long: None,
            connect: Duration::from_secs(60),
            watch: None,
        })
    }

    /// Watch calls (see `watch`); `show`: with a status line.
    pub fn set_watch(&mut self, show: bool) {
        self.watch = Some(show);
    }

    /// How to open another connection to this bridge.
    #[must_use]
    pub fn sibling_args(&self) -> Sibling {
        Sibling {
            socket: self.socket.clone(),
            token: self.token.clone(),
        }
    }

    /// Timeouts from the config (`timeout.call`, `timeout.connect`).
    pub fn set_timeouts(&mut self, cfg: &Config) {
        self.short = cfg.read_timeout();
        self.long = cfg.long_read_timeout();
        self.connect = cfg.connect_timeout();
    }

    /// One reply wait for every command (`--timeout`).
    pub fn set_timeout(&mut self, t: Option<Duration>) {
        self.short = t;
        self.long = t;
    }

    /// Enable per-round-trip timing on stderr (`-v`).
    pub fn set_verbose(&mut self, on: bool) {
        self.verbose = on;
    }

    /// Drop the bridge's `notes` instead of printing them (`-q`).
    pub fn set_quiet(&mut self, on: bool) {
        self.quiet = on;
    }

    /// Target `program` with every following request (None = the bridge's
    /// current program). Per request: the bridge's current program — what
    /// other clients see — is never switched.
    pub fn set_program(&mut self, program: Option<String>) {
        self.program = program;
    }

    /// Say of each note that it is about `name` (None: about the program
    /// the command is on).
    pub fn set_about(&mut self, name: Option<String>) {
        self.about = name;
    }

    /// The program requests target (None = the bridge's current one).
    #[must_use]
    pub fn program(&self) -> Option<&str> {
        self.program.as_deref()
    }

    /// Run `cmd` (args: an object, or `Json::Null` for none).
    pub fn call(&mut self, cmd: &str, args: Json) -> Result<Json> {
        self.call_in(if is_long(cmd) { self.long } else { self.short }, cmd, args)
    }

    /// `call`, however short the command: it may wait behind a job as long
    /// as a long one runs.
    pub fn call_behind(&mut self, cmd: &str, args: Json) -> Result<Json> {
        self.call_in(self.long, cmd, args)
    }

    fn call_in(&mut self, timeout: Option<Duration>, cmd: &str, args: Json) -> Result<Json> {
        if self.watch.is_some() && crate::watch::interrupted() {
            return Err(WireError::new(Code::Cancelled, "interrupted").into());
        }
        self.mend()?;
        // Any call may wait behind another client's long job: watched, so
        // the wait shows and Ctrl-C cancels it (nothing shows under 1 s).
        let watch = self
            .watch
            .map(|show| crate::watch::Watch::start(self, cmd, &args, show));
        let reply = self.send(cmd, args, timeout);
        match watch.and_then(|w| w.left()) {
            // the wait was ended: an error of the job's own is that
            Some(job) if reply.is_err() && self.poisoned => Err(Error::GoesOn {
                cmd: cmd.to_string(),
                job,
            }),
            _ => reply,
        }
    }

    /// Its connection once more, for the watcher to end a wait on it.
    pub fn stream(&self) -> std::io::Result<std::os::unix::net::UnixStream> {
        self.conn.stream()
    }

    /// A new connection for one that is of no more use.
    fn mend(&mut self) -> Result<()> {
        if self.poisoned {
            self.conn = Conn::connect(&self.socket, self.connect)?;
            self.poisoned = false;
        }
        Ok(())
    }

    /// Whether it is there, and what it is: answered within `time`.
    pub fn ping(&mut self, time: Duration) -> Result<Json> {
        self.send("ping", Json::Null, Some(time))
    }

    /// Shut the bridge down. Its answer means the programs are saved (or
    /// were not to be), so it takes as long as saving does.
    pub fn shutdown(&mut self, save: bool) -> Result<()> {
        let wait = (!save).then_some(Duration::from_secs(5));
        self.send("shutdown", serde_json::json!({ "save": save }), wait)
            .map(|_| ())
    }

    /// One request → one response, matched by id.
    fn send(&mut self, cmd: &str, args: Json, timeout: Option<Duration>) -> Result<Json> {
        self.mend()?;
        self.next_id += 1;
        let (id, from) = (self.next_id, client_id());
        let req = Request {
            v: crate::proto::PROTO_V,
            id,
            cmd,
            args: Some(&args).filter(|a| !a.is_null()),
            tok: self.token.as_deref(),
            prog: self.program.as_deref(),
            from: Some(&from),
        };
        let started = Instant::now();
        let resp = match self.conn.round_trip(&req, timeout) {
            Ok(r) => r,
            Err(e) => {
                self.poisoned = true;
                return Err(e);
            }
        };
        if self.verbose {
            let ms = started.elapsed().as_secs_f64() * 1e3;
            crate::notes::note(false, &format!("{cmd} {ms:.1} ms"));
        }
        if resp.id != id && resp.id != 0 {
            self.poisoned = true;
            return Err(Error::Bridge(format!(
                "response id {} does not match request id {id} (stale response)",
                resp.id
            )));
        }
        let mut data = resp.into_data()?;
        // A guess the bridge made (a name matched by substring): one stderr
        // line each, never part of the output.
        if let Some(Json::Array(notes)) = data.as_object_mut().and_then(|o| o.remove("notes")) {
            let about = self.about.as_ref().map(|a| format!("{a}: "));
            let about = about.unwrap_or_default();
            for n in notes.iter().filter_map(Json::as_str) {
                crate::notes::note(self.quiet, &format!("{about}{n}"));
            }
        }
        Ok(data)
    }
}
