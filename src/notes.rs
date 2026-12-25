//! `[gd]` notes on stderr: what changes an answer's meaning.

use std::cell::RefCell;

/// A note now, unless `-q`.
pub fn note(quiet: bool, msg: &str) {
    if !quiet {
        eprintln!("[gd] {msg}");
    }
}

thread_local! {
    static AFTER: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// A note that belongs after the answer (the line saying a list was cut),
/// `-q` or not: printed by `flush`, once stdout has the answer.
pub fn after(msg: &str) {
    AFTER.with(|a| a.borrow_mut().push(msg.to_string()));
}

/// The notes `after` kept, taken.
#[must_use]
pub fn take() -> Vec<String> {
    AFTER.with(RefCell::take)
}

/// The notes `after` kept, now.
pub fn flush() {
    for m in take() {
        note(false, &m);
    }
}
