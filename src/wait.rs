//! Waiting: a deadline for all the steps of something, and for what a file
//! descriptor has to say.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr;
use std::time::{Duration, Instant};

/// When a wait is over; or never.
#[derive(Debug, Clone, Copy)]
pub struct Deadline(Option<Instant>);

impl Deadline {
    /// `time` from now. None: never, and so is a time the clock can't hold.
    #[must_use]
    pub fn after(time: Option<Duration>) -> Self {
        Self(time.and_then(|t| Instant::now().checked_add(t)))
    }

    /// This one, or `time` from now where that is sooner.
    #[must_use]
    pub fn or_after(self, time: Duration) -> Self {
        let other = Self::after(Some(time));
        Self(self.0.into_iter().chain(other.0).min())
    }

    /// The time left; None: without end.
    #[must_use]
    pub fn left(self) -> Option<Duration> {
        self.0
            .map(|at| at.saturating_duration_since(Instant::now()))
    }

    #[must_use]
    pub fn passed(self) -> bool {
        self.left() == Some(Duration::ZERO)
    }

    /// Sleep for `time`, but not past the deadline.
    pub fn sleep(self, time: Duration) {
        std::thread::sleep(self.or_after(time).left().unwrap_or(time));
    }
}

/// Wait until `fd` has one of `events`, or was closed or broken; false: the
/// deadline passed first.
pub fn ready(fd: BorrowedFd<'_>, events: libc::c_short, until: Deadline) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let left = until.left().map(|l| libc::timespec {
            tv_sec: l.as_secs().try_into().unwrap_or(libc::time_t::MAX),
            tv_nsec: l.subsec_nanos().into(),
        });
        let left = left.as_ref().map_or(ptr::null(), ptr::from_ref);
        // SAFETY: one pollfd, a timespec that outlives the call or none, and
        // no signal mask.
        let n = unsafe { libc::ppoll(&raw mut poll, 1, left, ptr::null()) };
        if n >= 0 {
            return Ok(n > 0);
        }
        // A signal (Ctrl-C, which cancels the job) is not the end of a wait.
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;

    const MOMENT: Duration = Duration::from_millis(30);

    #[test]
    fn a_deadline_may_be_never() {
        for never in [None, Some(Duration::MAX)] {
            let d = Deadline::after(never);
            assert!(!d.passed() && d.left().is_none());
            assert!(d.or_after(MOMENT).left().unwrap() <= MOMENT);
        }
        assert!(Deadline::after(Some(Duration::ZERO)).passed());
        let soon = Deadline::after(Some(MOMENT));
        assert!(soon.or_after(Duration::MAX).left().unwrap() <= MOMENT);
    }

    #[test]
    fn a_sleep_ends_with_the_deadline() {
        let (t, d) = (Instant::now(), Deadline::after(Some(MOMENT)));
        d.sleep(Duration::from_secs(60));
        assert!(d.passed() && t.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_descriptor_is_waited_for() {
        let (read, mut write) = io::pipe().unwrap();
        let t = Instant::now();
        let until = Deadline::after(Some(MOMENT));
        assert!(!ready(read.as_fd(), libc::POLLIN, until).unwrap());
        assert!(t.elapsed() >= MOMENT);
        write.write_all(b"x").unwrap();
        // what is there counts, whatever the time
        assert!(ready(read.as_fd(), libc::POLLIN, until).unwrap());
        drop(write);
        assert!(ready(read.as_fd(), libc::POLLIN, Deadline::after(None)).unwrap());
    }
}
