//! A bridge's endpoint file, and a connection to its socket: a line out, a
//! line back, each wait up to a deadline.

use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::error::{Code, Error, Result, WireError};
use crate::proto::{Request, Response};
use crate::wait::{self, Deadline};

/// How a bridge is reached: what it writes when it listens, in a file only
/// its owner can read (`Server.bindAndPublish`).
#[derive(Debug, Clone, Deserialize)]
pub struct EndpointFile {
    pub pid: u32,
    /// Its API level (`proto::API_V`).
    pub api: u32,
    /// Its name and version.
    #[serde(default)]
    pub bridge: String,
    pub socket: PathBuf,
    /// Seconds since 1970.
    #[serde(default)]
    pub started: u64,
    /// The secret every request carries.
    #[serde(default)]
    pub token: Option<String>,
    /// The process is Ghidra's GUI, with gd's plugin: never gd's to stop.
    #[serde(default)]
    pub gui: bool,
}

impl EndpointFile {
    /// None: there is none, or not all of one.
    #[must_use]
    pub fn read(path: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }
}

/// The pauses between attempts to connect: each is twice the one before.
const FIRST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(2);

/// The most read before the deadline is looked at again.
const CHUNK: usize = 1 << 20;

/// One connection, for all the requests of a run.
pub struct Conn {
    /// Never blocks: `wait::ready` does, which knows the deadline.
    stream: UnixStream,
    /// What was read and not used yet: the start of the next reply.
    buf: Vec<u8>,
}

impl Conn {
    /// Connect, trying again until `within` has passed where that may help:
    /// nothing was sent yet.
    pub fn connect(socket: &Path, within: Duration) -> Result<Self> {
        let (started, until) = (Instant::now(), Deadline::after(Some(within)));
        let mut pause = FIRST_PAUSE;
        loop {
            let e = match open(socket) {
                Ok(stream) => {
                    return Ok(Self {
                        stream,
                        buf: Vec::new(),
                    });
                }
                Err(e) => e,
            };
            // Nobody listens (yet, or any more), or too many wait already.
            let passes = matches!(
                e.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::WouldBlock
            );
            if !passes || until.passed() {
                let tried = if pause > FIRST_PAUSE {
                    format!(" (tried for {:.1} s)", started.elapsed().as_secs_f64())
                } else {
                    String::new()
                };
                let socket = socket.display();
                return Err(Error::Bridge(format!(
                    "cannot connect to {socket}: {e}{tried}"
                )));
            }
            until.sleep(pause);
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    /// The connection once more, for another thread to end a wait on it.
    pub fn stream(&self) -> io::Result<UnixStream> {
        self.stream.try_clone()
    }

    /// Send a request and read its reply, all of it within `timeout` (None:
    /// however long it takes). After an error the connection is of no more
    /// use: that reply may still come.
    pub fn round_trip(&mut self, request: &Request, timeout: Option<Duration>) -> Result<Response> {
        let until = Deadline::after(timeout);
        let mut line = serde_json::to_vec(request).map_err(|e| Error::Other(e.to_string()))?;
        line.push(b'\n');
        let end = match self.send(&line, until) {
            // A bridge that closes without reading it all may have said why.
            Err(e) if !closed(&e) => Err(e),
            _ => self.line(until),
        }
        .map_err(|e| failed(&e, timeout))?;
        let reply = serde_json::from_slice(&self.buf[..end])
            .map_err(|e| Error::Bridge(format!("malformed bridge response: {e}")));
        self.buf.drain(..=end);
        self.buf.shrink_to(CHUNK); // one big reply is not for the whole run
        reply
    }

    fn send(&mut self, mut line: &[u8], until: Deadline) -> io::Result<()> {
        while !line.is_empty() {
            match self.stream.write(line) {
                Ok(n) => line = &line[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if !wait::ready(self.stream.as_fd(), libc::POLLOUT, until)? {
                        return Err(ErrorKind::TimedOut.into());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Read until the buffer has a whole line: where that ends.
    fn line(&mut self, until: Deadline) -> io::Result<usize> {
        let mut searched = 0;
        let mut ended: Option<io::Error> = None;
        loop {
            let new = &self.buf[searched..];
            if let Some(n) = new.iter().position(|&b| b == b'\n') {
                return Ok(searched + n);
            }
            // Only now: a bridge that closes may have answered first.
            if let Some(e) = ended {
                return Err(e);
            }
            if until.passed() {
                return Err(ErrorKind::TimedOut.into());
            }
            searched = self.buf.len();
            // Straight into the buffer, all there is.
            let mut some = (&self.stream).take(CHUNK as u64);
            match some.read_to_end(&mut self.buf) {
                Ok(CHUNK) => {}
                Ok(_) => ended = Some(ErrorKind::UnexpectedEof.into()),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if self.buf.len() == searched {
                        wait::ready(self.stream.as_fd(), libc::POLLIN, until)?;
                    }
                }
                Err(e) => ended = Some(e),
            }
        }
    }
}

/// The other end is closed; reset is closed with something unread.
fn closed(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
    )
}

/// What a request failed of, where the system's error says it.
fn failed(e: &io::Error, timeout: Option<Duration>) -> Error {
    match (e.kind(), timeout) {
        (ErrorKind::TimedOut, Some(t)) => Error::Timeout(format!(
            "no reply in {t:?}: the job may still be running in the bridge"
        )),
        _ if closed(e) => Error::Bridge(
            "it closed the connection without a reply: it may have crashed or been \
             restarted; try again, or see `gd status`"
                .into(),
        ),
        _ => WireError::new(Code::Io, format!("the connection to the bridge: {e}")).into(),
    }
}

/// A connection that never blocks, from its making: std's `connect` waits
/// without end for a bridge that takes no connections and has its queue
/// full.
fn open(socket: &Path) -> io::Result<UnixStream> {
    // SAFETY: an address of all zeros is one.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = socket.as_os_str().as_bytes();
    // A zero ends the path, and one at its start is another kind of address.
    if path.is_empty() || path.contains(&0) || path.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "no path a socket can have",
        ));
    }
    for (to, &from) in addr.sun_path.iter_mut().zip(path) {
        *to = from as libc::c_char;
    }
    let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: numbers alone; the descriptor is checked, and nobody else's.
    let fd = match unsafe { libc::socket(libc::AF_UNIX, kind, 0) } {
        -1 => return Err(io::Error::last_os_error()),
        fd => unsafe { OwnedFd::from_raw_fd(fd) },
    };
    let stream = UnixStream::from(fd);
    let len = size_of_val(&addr) as libc::socklen_t;
    // SAFETY: an address of that length.
    let r = unsafe {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
        libc::connect(fd, (&raw const addr).cast(), len)
    };
    if r == 0 {
        Ok(stream)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests;
