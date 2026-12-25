//! What gd says on stderr: `[gd]` notes, which change what an answer means,
//! and errors. Nobody may read it any more (`2>&1 | head`), which ends
//! nothing gd does.

use std::cell::RefCell;
use std::fmt::Display;
use std::io::Write;

use crate::cli::STYLES;

/// A line: `head`, gd's own words, in color or not, then `text`, which may
/// hold a name of the binary's.
fn line(head: impl Display, text: &str) {
    let text = crate::render::printable(text);
    let _ = anstream::stderr().write_all(format!("{head}{text}\n").as_bytes());
}

/// `text` as it is: a question, or what redraws a line on a terminal.
pub fn put(text: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(text.as_bytes()).and_then(|()| err.flush());
}

/// A note now, unless `-q`.
pub fn note(quiet: bool, msg: &str) {
    if !quiet {
        line("[gd] ", msg);
    }
}

/// `error: MSG`, then a `tip:` line for each way on, as clap prints its
/// errors; colored where clap colors its own.
pub fn error(msg: &str, tips: &[String]) {
    let (err, tip) = (STYLES.get_error(), STYLES.get_valid());
    line(format!("{err}error:{err:#} "), msg);
    for t in tips {
        line(format!("  {tip}tip:{tip:#} "), t);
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
