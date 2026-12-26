//! Error types. `Error` (thiserror) for library-level errors with stable
//! codes; `anyhow::Error` at the CLI boundary for context chaining.

/// Process exit codes.
pub mod exitcode {
    pub const OK: i32 = 0;
    pub const RUNTIME: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const BRIDGE: i32 = 3;
    pub const NO_GHIDRA: i32 = 4;
    /// Stopped by Ctrl-C (or SIGTERM, SIGHUP), as a shell reports it.
    pub const INTERRUPTED: i32 = 130;
}

/// Stable error code, shared with the bridge (`Err.Code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Unknown command name.
    UnknownCmd,
    /// Malformed arguments.
    BadArgs,
    /// No program loaded / program does not exist.
    NoProgram,
    /// Target (function/symbol/type/…) not found.
    NotFound,
    /// Job cancelled.
    Cancelled,
    /// Program job queue full.
    Busy,
    /// Operation invalid in the bridge's current state (e.g. program open).
    BadState,
    /// Missing or wrong endpoint token.
    Unauthorized,
    /// I/O failure (socket, file).
    Io,
    /// Anything else.
    Internal,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::UnknownCmd => "unknown_cmd",
            Code::BadArgs => "bad_args",
            Code::NoProgram => "no_program",
            Code::NotFound => "not_found",
            Code::Cancelled => "cancelled",
            Code::Busy => "busy",
            Code::BadState => "bad_state",
            Code::Unauthorized => "unauthorized",
            Code::Io => "io",
            Code::Internal => "internal",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "unknown_cmd" => Some(Self::UnknownCmd),
            "bad_args" => Some(Self::BadArgs),
            "no_program" => Some(Self::NoProgram),
            "not_found" => Some(Self::NotFound),
            "cancelled" => Some(Self::Cancelled),
            "busy" => Some(Self::Busy),
            "bad_state" => Some(Self::BadState),
            "unauthorized" => Some(Self::Unauthorized),
            "io" => Some(Self::Io),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// A wire error: stable code, message, and the ways on (`tip:` lines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    pub code: Code,
    pub msg: String,
    pub hints: Vec<String>,
    /// `gd java`: what the code printed before it failed.
    pub output: Option<String>,
    /// `gd java`: the lines of the code that are wrong.
    pub at: Vec<crate::proto::ErrAt>,
    /// The bridge's answer, not an error gd made.
    pub from_bridge: bool,
}

impl WireError {
    pub fn new(code: Code, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            hints: Vec::new(),
            output: None,
            at: Vec::new(),
            from_bridge: false,
        }
    }
}

/// Of a job that goes on without the gd that asked for it.
pub const GOES_ON: &str = "`gd status` shows how far it is, `gd close` stops it";

/// Library error enum.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bridge's message; the code picks the exit status.
    #[error("{}", .0.msg)]
    Wire(WireError),

    #[error(transparent)]
    Filter(#[from] rda_common::filter::Error),

    /// A list option that cannot apply (exit status 2).
    #[error("{0}")]
    Usage(String),

    #[error(
        "unknown output format '{0}' (expected: table, compact, json, jsonl, csv, tsv, ids, tree, c, asm)"
    )]
    Format(String),

    #[error("config: {0}")]
    Config(String),

    #[error("no Ghidra installation found")]
    GhidraNotFound,

    #[error("{0}")]
    GhidraInvalid(String),

    #[error(
        "no JDK found: Ghidra needs a full one, with javac, {} or later",
        crate::ghidra::JDK_MIN
    )]
    JdkNotFound,

    #[error("bridge: {0}")]
    Bridge(String),

    #[error("{0}")]
    Timeout(String),

    /// gd is told to stop, its job isn't (`watch.rs`).
    #[error("stopped by SIGTERM: {cmd} goes on in the bridge (job {job})")]
    GoesOn { cmd: String, job: u64 },

    #[error("doctor: a check failed (FAIL rows)")]
    DoctorFailed,

    #[error("{0}")]
    Other(String),
}

impl Error {
    /// An error with ways on, printed as `tip:` lines (as the bridge's
    /// carry them).
    pub fn hinted<H: Into<String>>(
        code: Code,
        msg: impl Into<String>,
        hints: impl IntoIterator<Item = H>,
    ) -> Self {
        let mut w = WireError::new(code, msg);
        w.hints = hints.into_iter().map(Into::into).collect();
        Error::Wire(w)
    }

    /// The ways on: a bridge error's hints, or this error's own.
    #[must_use]
    pub fn hints(&self) -> Vec<String> {
        let own: &[&str] = match self {
            Error::Wire(w) => return w.hints.clone(),
            Error::GhidraNotFound | Error::GhidraInvalid(_) => {
                &["GD_INSTALL_DIR or `gd cfg set install_dir DIR` names one"]
            }
            Error::JdkNotFound => {
                &["JAVA_HOME_OVERRIDE in <install>/support/launch.properties picks one"]
            }
            Error::Timeout(_) => &[
                "--timeout SECS waits longer (0: as long as it takes)",
                "`gd status` shows what the bridge is busy with",
            ],
            Error::GoesOn { .. } => &[GOES_ON],
            _ => &[],
        };
        own.iter().map(|s| (*s).to_string()).collect()
    }

    /// Process exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Filter(_) | Error::Usage(_) | Error::Format(_) => exitcode::USAGE,
            Error::GhidraNotFound | Error::GhidraInvalid(_) | Error::JdkNotFound => {
                exitcode::NO_GHIDRA
            }
            Error::Bridge(_)
            | Error::Wire(WireError {
                code: Code::Busy | Code::NoProgram | Code::Unauthorized,
                ..
            }) => exitcode::BRIDGE,
            Error::Wire(WireError {
                code: Code::BadArgs | Code::UnknownCmd,
                ..
            }) => exitcode::USAGE,
            _ => exitcode::RUNTIME,
        }
    }
}

// Not `#[from]`: that would make the WireError the source, and `{e:#}`
// would print the message twice.
impl From<WireError> for Error {
    fn from(w: WireError) -> Self {
        Error::Wire(w)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
