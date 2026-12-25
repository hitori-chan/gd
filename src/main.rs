//! gd entry point: parse → settings and workspace → bridge → run → print.

use std::io::Write;

use gd::app::{App, Session};
use gd::cli;
use gd::cmds;
use gd::error::{Error, exitcode};

fn main() {
    let cli = cli::parse();
    std::process::exit(run(cli));
}

fn run(cli: cli::Cli) -> i32 {
    let app = match App::new(cli) {
        Ok(a) => a,
        Err(e) => return fail(None, &e, exitcode::USAGE),
    };
    // Validate the query plan (filter syntax, regexes) before touching the
    // bridge: a typo must not cost a JVM start.
    if let Err(e) = app.plan_for(&app.cli.command) {
        return fail(Some(&app), &e, exitcode::USAGE);
    }
    let mut session: Option<Session> = None;
    if app.cli.command.requires_bridge() {
        match Session::ensure(&app) {
            Ok(s) => session = Some(s),
            Err(e) => return fail(Some(&app), &e, exitcode::BRIDGE),
        }
    }
    match cmds::run(&app, &mut session, &app.cli.command) {
        Ok(out) => {
            // `gd … | head` closes the pipe early: not an error.
            let mut stdout = std::io::stdout().lock();
            let written = stdout
                .write_all(out.as_bytes())
                .and_then(|()| stdout.flush());
            gd::notes::flush();
            match written {
                Ok(()) => exitcode::OK,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => exitcode::OK,
                Err(e) => {
                    error(&format!("write stdout: {e}"), &[]);
                    exitcode::RUNTIME
                }
            }
        }
        Err(e) => fail(Some(&app), &e, exitcode::RUNTIME),
    }
}

/// Print `e` with its ways on; its exit status (`default` for an error
/// that has none of its own).
fn fail(app: Option<&App>, e: &anyhow::Error, default: i32) -> i32 {
    let ours = e.downcast_ref::<Error>();
    let mut tips: Vec<String> = ours.map(Error::hints).unwrap_or_default();
    // What the bridge didn't find may be in another program.
    let not_found = ours.is_some_and(
        |e| matches!(e, Error::Wire(w) if w.from_bridge && w.code == gd::error::Code::NotFound),
    );
    if let Some(d) = app.and_then(App::implicit_db).filter(|_| not_found) {
        tips.push(format!(
            "in {d}, the workspace default (-d picks another program)"
        ));
    }
    error(&format!("{e:#}"), &tips);
    if gd::watch::interrupted() {
        return exitcode::INTERRUPTED;
    }
    ours.map_or(default, Error::exit_code)
}

/// `error: MSG`, then a `tip:` line for each way on, as clap prints its
/// errors; colored on a terminal.
fn error(msg: &str, tips: &[String]) {
    use std::io::IsTerminal;
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (err, tip) = if color {
        (*cli::STYLES.get_error(), *cli::STYLES.get_valid())
    } else {
        Default::default()
    };
    let mut out = format!("{err}error:{err:#} {msg}\n");
    for t in tips {
        out.push_str(&format!("  {tip}tip:{tip:#} {t}\n"));
    }
    eprint!("{out}");
}
