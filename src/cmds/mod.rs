//! Command handlers: `Commands` → already-rendered stdout string.
//!
//! Every handler resolves its own output format via `app.output_format`
//! (--json, -o, the command's own, the `format` setting, then a table on a
//! terminal and compact rows in a pipe), calls the bridge, runs the query
//! plan's client pipeline, and renders.

pub mod annotate;
pub mod carry;
pub mod config;
pub mod data;
pub mod diff;
pub mod doctor;
pub mod export;
pub mod find;
pub mod functions;
pub mod gui;
pub mod help;
pub mod image_diff;
pub mod images;
pub mod java;
mod locals;
pub mod matches;
pub mod moved;
pub mod open;
pub mod program;
pub mod prune;
mod script_cache;
pub mod sym_copy;
pub mod tools;
pub mod tree;

use serde_json::Value as Json;

use crate::app::{App, Session};
use crate::cli::{Commands, DiffCmd, ScriptCmd};
use crate::plan::{Columns, Plan, Post, fetch_to_value};
use crate::render::Format;
use anyhow::{Context, Result, anyhow};

/// The rows of a list reply (or its total alone, asked with `count_only`)
/// through the list options, rendered.
fn finish(app: &App, post: Post, data: Json, fmt: Format) -> Result<String> {
    if post.count_only
        && data.get("count_only") == Some(&Json::Bool(true))
        && let Some(total) = data.get("total").and_then(Json::as_u64)
    {
        return Ok(post.count_from_total(total));
    }
    let more = data.get("truncated") == Some(&Json::Bool(true));
    let rows = rows_of(data);
    let (count_only, asked) = (post.count_only, post.asked());
    let rows = post.kept(rows, more, app.cli.quiet)?;
    if count_only {
        return Ok(format!("{}\n", rows.len()));
    }
    // Nothing in the program the workspace picked among several: say so.
    if rows.is_empty()
        && app.cli.command.requires_bridge()
        && let Some(d) = app.implicit_db()
    {
        note(
            app,
            &format!("no rows in {d}, the workspace default (-d picks another program)"),
        );
    }
    Ok(crate::render::render_fields(&rows, &asked, fmt)?)
}

/// A list command: `cmd` with the plan's paging and filter plus `extra`,
/// then the client pipeline, rendered.
pub fn list(
    app: &App,
    s: &mut Session,
    full: &Commands,
    cmd: &str,
    extra: serde_json::Map<String, Json>,
) -> Result<String> {
    list_plan(app, s, app.plan_for(full)?, cmd, extra)
}

/// Printed at once: before an answer, or the error of a command that has
/// something to show all the same.
pub(crate) fn print(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    // a reader gone (`| head`) ends nothing: the command has run
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// `list` with a plan the command changed.
pub(crate) fn list_plan(
    app: &App,
    s: &mut Session,
    plan: Plan,
    cmd: &str,
    extra: serde_json::Map<String, Json>,
) -> Result<String> {
    let data = s.client.call(cmd, fetch_to_value(&plan.fetch, extra))?;
    finish(app, plan.post, data, app.output_format(None))
}

/// `list`, each row changed first (a field read from another): the list
/// options see what `change` made.
pub fn list_with(
    app: &App,
    s: &mut Session,
    full: &Commands,
    cmd: &str,
    extra: serde_json::Map<String, Json>,
    change: fn(&mut Json),
) -> Result<String> {
    let plan = app.plan_for(full)?;
    let mut data = s.client.call(cmd, fetch_to_value(&plan.fetch, extra))?;
    if let Some(rows) = data.get_mut("rows").and_then(Json::as_array_mut) {
        rows.iter_mut().for_each(change);
    }
    finish(app, plan.post, data, app.output_format(None))
}

/// A reply the bridge doesn't page: every list option applied here.
pub fn reply(app: &App, full: &Commands, data: Json, fmt: Format) -> Result<String> {
    finish(app, app.local_plan(full)?, data, fmt)
}

/// Rows made here: every list option applied.
pub fn rows(app: &App, full: &Commands, rows: Vec<Json>, fmt: Format) -> Result<String> {
    reply(app, full, serde_json::json!({ "rows": rows }), fmt)
}

/// Output of a mutation: `json` → pretty object, `jsonl` → the object on
/// one line, anything else (a terminal's table, a pipe's compact) → the
/// terse `text`.
pub fn mutation_output(fmt: Format, d: &Json, text: &str) -> Result<String> {
    match fmt {
        Format::Json => Ok(pretty(d)? + "\n"),
        Format::Jsonl => serde_json::to_string(d)
            .map(|s| s + "\n")
            .context("serialize"),
        _ => {
            let text = crate::render::printable(text);
            let end = if text.ends_with('\n') { "" } else { "\n" };
            Ok(format!("{text}{end}"))
        }
    }
}

/// A short confirmation: text in a format for people (a terminal's, a
/// pipe's compact), else `{"ok":true,"msg":…}`.
#[must_use]
pub fn message(app: &App, msg: &str) -> String {
    if app.output_format(None).is_human() {
        format!("{}\n", crate::render::printable(msg))
    } else {
        format!("{}\n", serde_json::json!({"ok": true, "msg": msg}))
    }
}

/// One object: `key  value` lines in a format for people, else JSON.
pub fn object(app: &App, v: &Json) -> Result<String> {
    let fmt = app.output_format(None);
    Ok(match (fmt, v) {
        (Format::Table | Format::Compact, Json::Object(m)) => crate::render::render_object(m),
        (Format::Json, _) => pretty(v)? + "\n",
        _ => crate::render::render(std::slice::from_ref(v), fmt)?,
    })
}

/// `object` with `--fields` applied.
pub fn object_fields(app: &App, v: &Json, fields: Option<&str>) -> Result<String> {
    let Some(f) = fields else {
        return object(app, v);
    };
    let v = crate::plan::project_object(v.clone(), f)?;
    match app.output_format(None) {
        fmt @ (Format::Csv | Format::Tsv) => {
            let columns = Columns::parse(f)?;
            Ok(crate::render::render_fields(&[v], columns.asked(), fmt)?)
        }
        _ => object(app, &v),
    }
}

/// A `[gd]` note on stderr, unless -q.
pub fn note(app: &App, msg: &str) {
    crate::notes::note(app.cli.quiet, msg);
}

/// A word as a shell reads it back: bare when plain, else in '…'.
#[must_use]
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._+-:@%,=".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// A path a message shows, as a word of a command: a shell reads `~` as the
/// home directory outside quotes alone.
#[must_use]
pub fn shell_path(shown: &str) -> String {
    match shown.strip_prefix("~/") {
        Some(rest) if !rest.is_empty() => format!("~/{}", shell_word(rest)),
        _ => shell_word(shown),
    }
}

/// Pretty-print JSON.
pub fn pretty(v: &Json) -> Result<String> {
    serde_json::to_string_pretty(v).context("serialize")
}

/// The `rows` of a list-shaped reply.
#[must_use]
pub fn rows_of(mut data: Json) -> Vec<Json> {
    match data.get_mut("rows").map(Json::take) {
        Some(Json::Array(rows)) => rows,
        _ => Vec::new(),
    }
}

/// Dispatch. `session` is the program's bridge for the commands that
/// `requires_bridge` (main opens it); the others open what they need.
pub fn run(app: &App, session: &mut Option<Session>, command: &Commands) -> Result<String> {
    match command {
        // ── program ───────────────────────────────────────────────────────
        Commands::Open(a) => open::open(app, session, a),
        Commands::Info { stats, fields } => {
            program::info(app, must(session)?, *stats, fields.as_deref())
        }
        Commands::Ls { all, .. } => program::ls(app, *all, command),
        Commands::Use { db } => program::use_db(app, db.as_deref()),
        Commands::Save => program::save(app, must(session)?),
        Commands::Close { no_save } => program::close(app, session, *no_save),
        Commands::Status { .. } => program::status(app, command),
        Commands::Rm { db, force } => program::rm(app, session, db, *force),
        Commands::Proj { cmd } => program::proj(app, cmd, command),
        Commands::Prune(a) => prune::prune(app, a, command),

        // ── code ──────────────────────────────────────────────────────────
        Commands::Dis(a) => functions::dis(app, must(session)?, a, command),
        Commands::Dec(a) => functions::dec(app, must(session)?, a),
        Commands::Fn { cmd } => functions::func(app, must(session)?, cmd, command),
        Commands::Xref { cmd } => data::xref(app, must(session)?, cmd, command),
        Commands::Cg { cmd } => find::cg(app, must(session)?, cmd, command),
        Commands::Addr { targets, q } => data::addr(app, must(session)?, targets, q, command),
        Commands::Class { cmd } => data::class(app, must(session)?, cmd, command),

        // ── data ──────────────────────────────────────────────────────────
        Commands::Mem { cmd } => data::mem(app, must(session)?, cmd, command),
        Commands::Sym { cmd } => data::sym(app, must(session)?, cmd, command),
        Commands::Str { cmd } => data::str_(app, must(session)?, cmd, command),
        Commands::Type { cmd } => data::type_(app, must(session)?, cmd, command),
        Commands::Find { cmd } => find::find(app, must(session)?, cmd, command),

        // ── annotate ──────────────────────────────────────────────────────
        Commands::Lvar { cmd } => annotate::lvar(app, must(session)?, cmd, command),
        Commands::Cmt { cmd } => annotate::cmt(app, must(session)?, cmd, command),
        Commands::Tag { cmd } => annotate::tag(app, must(session)?, cmd, command),
        Commands::Patch { cmd } => annotate::patch(app, must(session)?, cmd, command),
        Commands::Undo { num, redo, list } => {
            annotate::undo(app, must(session)?, *num, *redo, *list, command)
        }

        // ── tools ─────────────────────────────────────────────────────────
        Commands::Diff {
            cmd: DiffCmd::Images { vs, image, .. },
        } => image_diff::diff(app, vs, image.as_deref(), command),
        Commands::Diff { cmd } => diff::diff(app, must(session)?, cmd, command),
        Commands::Java(a) => java::java(app, must(session)?, a, command),
        Commands::Script {
            cmd: ScriptCmd::Ls { pattern, .. },
        } => tools::script_list(app, pattern.as_deref(), command),
        Commands::Script { cmd } => tools::script(app, must(session)?, cmd),
        Commands::Batch(a) => tools::batch(app, session, a),
        Commands::Export(a) => export::export(app, must(session)?, a),
        Commands::Raw(a) => tools::raw(app, must(session)?, a, command),

        // ── setup ─────────────────────────────────────────────────────────
        Commands::Cfg { cmd } => config::config(app, cmd.as_ref()),
        Commands::Doctor { clear_stale } => doctor::doctor(app, *clear_stale),
        Commands::Gui { cmd } => gui::gui(app, cmd),
        #[cfg(feature = "setup")]
        Commands::Setup(a) => crate::setup::run(app, a),
        Commands::Help { topic } => Ok(help::help(topic)?),
    }
}

/// Run `f` on the other side `spec` (an alias, NAME or PROJECT:NAME, as -d
/// takes; None = this session as it is): another project's session, its
/// bridge started as needed, or this session scoped to another program
/// (restored after). Returns the side's name with the result.
pub fn on_other<T>(
    app: &App,
    s: &mut Session,
    spec: Option<&str>,
    f: impl FnOnce(&mut Session) -> Result<T>,
) -> Result<(String, T)> {
    let Some(spec) = spec else {
        let name = s.program_name().unwrap_or_else(|| "?".into());
        let r = f(s).map_err(|e| e.context(name.clone()))?;
        return Ok((name, r));
    };
    let t = app.resolve(spec)?;
    let name = t.label();
    if t.project != s.project {
        let mut other = Session::open(app, t.project, t.program)?;
        other.client.set_about(Some(name.clone()));
        // An error names the side it is about ("old: no function …").
        let r = f(&mut other).map_err(|e| e.context(name.clone()))?;
        return Ok((name, r));
    }
    let saved = s.client.program().map(str::to_string);
    s.turn_to(t.program);
    s.client.set_about(Some(name.clone()));
    let r = f(s);
    s.client.set_about(None);
    s.client.set_program(saved);
    let r = r.map_err(|e| e.context(name.clone()))?;
    Ok((name, r))
}

/// `path` made absolute against the cwd: the bridge resolves relative
/// paths in its own working directory, not the caller's.
#[must_use]
pub fn abs_path(path: &str) -> String {
    std::path::absolute(path)
        .map_or_else(|_| path.to_string(), |p| p.to_string_lossy().into_owned())
}

/// Text a command reads: `-` or none is stdin; `what` starts its errors.
pub fn input_text(path: Option<&std::path::Path>, what: &str) -> Result<String> {
    match path {
        Some(p) if p != std::path::Path::new("-") => {
            std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))
        }
        _ => {
            use std::io::{IsTerminal, Read};
            if std::io::stdin().is_terminal() {
                return Err(anyhow!("{what}: nothing on stdin"));
            }
            let mut t = String::new();
            std::io::stdin()
                .read_to_string(&mut t)
                .with_context(|| format!("{what}: cannot read stdin"))?;
            Ok(t)
        }
    }
}

/// The session main opened for a bridge command.
fn must(session: &mut Option<Session>) -> Result<&mut Session> {
    session.as_mut().ok_or_else(|| anyhow!("no bridge session"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rows_of_extracts_envelope() {
        let data = json!({"count": 2, "rows": [{"name": "a"}, {"name": "b"}]});
        assert_eq!(rows_of(data).len(), 2);
        assert!(rows_of(json!({"count": 0})).is_empty());
    }

    #[test]
    fn shell_words_quote_what_a_shell_reads() {
        assert_eq!(shell_word("kexts/a.macho"), "kexts/a.macho");
        assert_eq!(shell_word("a b"), "'a b'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
        assert_eq!(shell_path("~/a/kc"), "~/a/kc");
        assert_eq!(shell_path("~/a b/kc"), "~/'a b/kc'");
        assert_eq!(shell_path("a b/~/kc"), "'a b/~/kc'");
    }
}
