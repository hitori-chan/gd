//! Programs: info, ls, use, save, close, status, rm, proj.

use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use crate::app::{App, Session, Target};
use crate::bridge::{self, gpr_path, project_name, split_project_path};
use crate::cli::{Commands, ProjCmd};
use crate::cmds::export::State;
use crate::cmds::{message, object_fields, shell_word};
use crate::config::tilde;
use crate::error::{Code, Error};
use crate::workspace::{self};
use anyhow::{Result, anyhow};

/// `p` from the working directory when it is below it, else with `~`.
pub(crate) fn rel_to_cwd(app: &App, p: &Path) -> String {
    p.strip_prefix(app.config.cwd())
        .map_or_else(|_| tilde(p), |r| r.display().to_string())
}

pub fn info(app: &App, s: &mut Session, stats: bool, fields: Option<&str>) -> Result<String> {
    let detail = if stats { "stats" } else { "summary" };
    let mut d = s.client.call("program_info", json!({ "detail": detail }))?;
    if let Some(e) = app.db()?.alias.and_then(|a| app.ws.alias(&a)) {
        d["file"] = json!(app.ws.show(&e.file));
        if !e.file.exists() {
            d["file_missing"] = json!(true);
        }
    }
    object_fields(app, &d, fields)
}

pub fn save(app: &App, s: &mut Session) -> Result<String> {
    let d = s.client.call("save", Json::Null)?;
    let name = d.get("saved").and_then(Json::as_str).unwrap_or("?");
    crate::cmds::mutation_output(app.output_format(None), &d, &format!("saved {name}"))
}

/// `gd use [DB]`: the default program, shown or set.
pub fn use_db(app: &App, db: Option<&str>) -> Result<String> {
    let Some(db) = db else {
        return Ok(match &app.ws.default {
            Some(d) => {
                let file = app
                    .ws
                    .alias(d)
                    .map_or(String::new(), |e| format!(" ({})", app.ws.show_entry(e)));
                message(app, &format!("{d}{file}"))
            }
            None => message(app, "no default program (`gd use DB` sets one)"),
        });
    };
    let t = app.resolve(db)?;
    let Some(alias) = t.alias.clone() else {
        return Err(Error::hinted(
            Code::NotFound,
            format!("{db} is no alias of this workspace"),
            ["`gd open FILE` adds one; `gd ls` lists them"],
        )
        .into());
    };
    let file = app.ws.alias_file(app.config.cwd());
    workspace::set_default(&file, &alias)?;
    Ok(message(
        app,
        &format!("default = {alias} in {}", rel_to_cwd(app, &file)),
    ))
}

/// `gd ls`: the workspace's programs (its aliases, then the project's other
/// programs); `--all`: every program of every project in projects_dir.
pub fn ls(app: &App, all: bool, full: &Commands) -> Result<String> {
    let mut rows = Vec::new();
    if all {
        for project in projects(app) {
            let name = project_name(&project);
            for p in bridge::project_programs(&project) {
                let u = crate::used::of(&project, &p);
                let mut r = json!({
                    "name": p.trim_start_matches('/'),
                    "project": name,
                    "size": u.size,
                    "used": super::prune::ago(u.at),
                });
                if let Some(f) = u.file {
                    r["file"] = json!(tilde(&f));
                }
                rows.push(r);
            }
        }
    } else {
        let project = app.project_path().ok();
        let programs = project
            .as_deref()
            .map(bridge::project_programs)
            .unwrap_or_default();
        let open = project.as_deref().map(|p| open_programs(app, p));
        let open = open.unwrap_or_default();
        let mut seen = std::collections::HashSet::new();
        for (alias, entry) in &app.ws.dbs {
            let path = format!("/{alias}");
            seen.insert(path.clone());
            let mut r = json!({"name": alias, "file": app.ws.show(&entry.file)});
            if let Some((k, v)) = entry.field() {
                r[k] = json!(v);
            }
            if app.ws.default.as_deref() == Some(alias) {
                r["default"] = json!(true);
            }
            if !programs.contains(&path) {
                r["missing"] = json!(true);
            } else if open.contains(&path) {
                r["open"] = json!(true);
            }
            rows.push(r);
        }
        for p in programs.iter().filter(|p| !seen.contains(*p)) {
            let mut r = json!({"name": p.trim_start_matches('/')});
            if open.contains(p) {
                r["open"] = json!(true);
            }
            rows.push(r);
        }
        if rows.is_empty() {
            crate::cmds::note(app, "no programs here (`gd open FILE` imports one)");
        }
    }
    crate::cmds::rows(app, full, rows, app.output_format(None))
}

/// The projects in projects_dir, by name.
pub(super) fn projects(app: &App) -> Vec<PathBuf> {
    bridge::projects_in(&app.projects_dir)
}

/// The endpoint of the project's bridge, when its process is there.
fn running(project: &Path) -> Option<bridge::EndpointFile> {
    bridge::live_endpoint(&bridge::state_dir(project).ok()?)
}

/// Why a bridge has no status: what it says, or that it says nothing.
fn silent(e: &Error) -> String {
    match e {
        Error::Wire(w) if w.from_bridge => format!("says {}", w.msg),
        _ => "does not answer".into(),
    }
}

/// The programs a project's running bridge holds open (none when it is
/// down; never starts one).
fn open_programs(app: &App, project: &Path) -> Vec<String> {
    let Some(ef) = running(project) else {
        return Vec::new();
    };
    let st = match bridge::status(&ef) {
        Ok(st) => st,
        Err(e) => {
            let what = format!(
                "bridge pid {} {}: no telling what is open",
                ef.pid,
                silent(&e)
            );
            crate::cmds::note(app, &what);
            return Vec::new();
        }
    };
    let mut out: Vec<String> = st
        .get("cached_programs")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect();
    if let Some(p) = st.get("program").and_then(Json::as_str) {
        out.push(
            st.get("program_path")
                .and_then(Json::as_str)
                .map_or_else(|| format!("/{p}"), str::to_string),
        );
    }
    out
}

/// `gd status`: one row per running bridge (gd's state dir lists them).
pub fn status(app: &App, full: &Commands) -> Result<String> {
    let mut rows = Vec::new();
    for ef in bridge::endpoints() {
        let st = match bridge::status(&ef) {
            Ok(st) => st,
            Err(e) => {
                let mut r = json!({
                    "project": bridge::project_of(&ef).map(|p| project_name(&p)),
                    "pid": ef.pid,
                    "doing": silent(&e),
                });
                if ef.gui {
                    r["gui"] = json!(true);
                }
                rows.push(r);
                continue;
            }
        };
        let text = |k: &str| st.get(k).and_then(Json::as_str).map(str::to_string);
        let mut r = json!({
            "project": text("project").map(|p| project_name(Path::new(&p))),
            "pid": ef.pid,
            "program": text("program"),
        });
        if ef.gui {
            r["gui"] = json!(true);
        }
        let cached: Vec<&str> = st
            .get("cached_programs")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .map(|p| p.trim_start_matches('/'))
            .collect();
        if !cached.is_empty() {
            r["also"] = json!(cached);
        }
        let up = st.get("uptime_secs").and_then(Json::as_u64).unwrap_or(0);
        r["up"] = json!(duration(up));
        if let Some(job) = st.get("active_job").filter(|j| j.is_object()) {
            r["busy"] = job.get("cmd").cloned().unwrap_or(Json::Null);
            let ms = job.get("elapsed_ms").and_then(Json::as_u64).unwrap_or(0);
            r["for"] = json!(duration(ms / 1000));
            if let Some(doing) = crate::watch::doing(job) {
                r["doing"] = json!(doing);
            }
            let from = job.get("from").and_then(Json::as_str);
            let pid = from.and_then(|f| f.strip_prefix("gd-")?.parse::<u32>().ok());
            if let Some(pid) = pid.filter(|p| Path::new(&format!("/proc/{p}")).exists()) {
                r["client"] = json!(pid);
            }
        }
        if let Some(n) = st.get("queued").filter(|n| !n.is_null()) {
            r["queued"] = n.clone();
        }
        if let Some(v) = text("ghidra_version") {
            r["ghidra"] = json!(v);
        }
        rows.push(r);
    }
    if rows.is_empty() {
        crate::cmds::note(app, "no bridge running (commands start one)");
    }
    crate::cmds::rows(app, full, rows, app.output_format(None))
}

/// `95` → `1m35s`, `7300` → `2h01m`.
fn duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        s => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

/// Stop the bridge of `-d`'s project, its programs saved (or not).
pub fn close(app: &App, session: &mut Option<Session>, no_save: bool) -> Result<String> {
    let t = app.db()?;
    drop(session.take());
    let live = bridge::gui_of(&t.project).is_some()
        || matches!(bridge::probe(&t.project), bridge::Probe::Live(_));
    let orphan = || bridge::project_lock_holder(&t.project).is_some_and(bridge::process_is_bridge);
    if !live && !orphan() && !bridge::is_starting(&t.project) {
        return Ok(message(
            app,
            &format!("{}: no bridge running", project_name(&t.project)),
        ));
    }
    bridge::stop_with(&t.project, &app.config, app.cli.quiet, !no_save)?;
    let how = if no_save {
        "unsaved changes dropped"
    } else {
        "saved"
    };
    Ok(message(
        app,
        &format!("closed {} ({how})", project_name(&t.project)),
    ))
}

/// `gd rm DB…`: the programs out of their projects, and their aliases out
/// of the workspace: all of them, or none when one can't go. One that holds
/// work goes only with `force`.
pub fn rm(app: &App, session: &mut Option<Session>, dbs: &[String], force: bool) -> Result<String> {
    let mut targets: Vec<(Target, State)> = Vec::new();
    for db in dbs {
        let t = app.resolve(db)?;
        let twice = |(o, _): &(Target, _)| (&o.project, &o.program) == (&t.project, &t.program);
        if !targets.iter().any(twice) {
            let state = may_go(app, session, db, &t, force)?;
            targets.push((t, state));
        }
    }
    let mut gone = Vec::new();
    for (t, state) in targets {
        match delete(app, session, &t, state) {
            Ok(label) => gone.push(label),
            Err(e) => {
                if !gone.is_empty() {
                    crate::cmds::note(app, &format!("deleted {}", gone.join(", ")));
                }
                return Err(e);
            }
        }
    }
    Ok(message(app, &format!("deleted {}", gone.join(", "))))
}

/// The bridge of `t`'s project, when the project has the program.
fn holding<'a>(
    app: &App,
    session: &'a mut Option<Session>,
    t: &Target,
) -> Result<Option<(&'a mut Session, String)>> {
    let Some(program) = t.program.clone() else {
        return Ok(None);
    };
    if !bridge::project_programs(&t.project).contains(&format!("/{program}")) {
        return Ok(None);
    }
    let s = session.insert(Session::open(app, t.project.clone(), None)?);
    Ok(Some((s, program)))
}

/// `db` names a program, which nothing keeps from being deleted in the state
/// it is in.
fn may_go(
    app: &App,
    session: &mut Option<Session>,
    db: &str,
    t: &Target,
    force: bool,
) -> Result<State> {
    let Some(name) = &t.program else {
        let what = format!("{db} names a project, not a program");
        let tip = ["`gd proj rm PROJECT` deletes a project"];
        return Err(Error::hinted(Code::BadArgs, what, tip).into());
    };
    match holding(app, session, t)? {
        Some((s, program)) => {
            // Before advice to use --force: no GUI shows it.
            let check = json!({ "program": program, "check": true });
            s.client.call("delete_program", check)?;
            if force {
                return Ok(Json::Null);
            }
            s.client.set_program(Some(program));
            let (label, rm) = (t.label(), format!("gd rm {}", shell_word(&t.label())));
            let state = super::export::nothing_set(s, &label, &rm)?;
            s.client.set_program(None);
            Ok(state)
        }
        None if t.alias.is_some() => Ok(Json::Null), // the alias goes
        None => {
            let what = format!("no program {name} in {}", project_name(&t.project));
            Err(Error::hinted(Code::NotFound, what, ["`gd ls` lists them"]).into())
        }
    }
}

/// Delete the program and its alias; what to say was deleted.
fn delete(app: &App, session: &mut Option<Session>, t: &Target, state: State) -> Result<String> {
    if let Some((s, program)) = holding(app, session, t)? {
        let had = super::prune::Gone::program(&t.project, &program);
        let which = json!({ "program": program, "state": state });
        s.client.call("delete_program", which)?;
        crate::used::forget(&t.project, &program);
        super::prune::log("gd rm", &[had]);
    }
    let mut stays = "";
    if let Some(alias) = &t.alias {
        workspace::remove(&app.ws.alias_file(app.config.cwd()), alias)?;
        // in the file git tracks, which gd doesn't change
        if workspace::Workspace::load(app.config.workspace())?
            .alias(alias)
            .is_some()
        {
            stays = " (.gd.toml keeps its alias: gd changes .gd.local.toml here)";
        }
    }
    Ok(format!("{}{stays}", t.label()))
}

pub fn proj(app: &App, cmd: &ProjCmd, full: &Commands) -> Result<String> {
    match cmd {
        ProjCmd::Ls { .. } => {
            let rows: Vec<Json> = projects(app)
                .iter()
                .map(|p| {
                    let mut r = json!({
                        "name": project_name(p),
                        "programs": bridge::project_programs(p).len(),
                    });
                    if running(p).is_some() {
                        r["running"] = json!(true);
                    }
                    r["path"] = json!(tilde(p));
                    r
                })
                .collect();
            crate::cmds::rows(app, full, rows, app.output_format(None))
        }
        ProjCmd::Rm { name, force } => proj_rm(app, name, *force),
    }
}

fn proj_rm(app: &App, name: &str, force: bool) -> Result<String> {
    let path = app.project_at(name)?;
    if !gpr_path(&path).exists() {
        return Err(Error::hinted(
            Code::NotFound,
            format!("no project {name} ({})", tilde(&path)),
            ["`gd proj ls` lists them"],
        )
        .into());
    }
    bridge::not_in_gui(&path)?;
    let others = bridge::project_others(&path);
    if !force && let Some(first) = others.first() {
        return Err(Error::hinted(
            Code::BadState,
            format!(
                "{name} holds more than programs: {first}{}",
                if others.len() > 1 { ", …" } else { "" }
            ),
            [format!(
                "`gd proj rm {} --force` deletes it all",
                shell_word(name)
            )],
        )
        .into());
    }
    let had = super::prune::Gone::project(&path);
    if !force && !had.is_empty() {
        let mut s = Session::open(app, path.clone(), None)?;
        let rm = format!("gd proj rm {}", shell_word(name));
        let mut states = Vec::new();
        for program in had.iter().map(super::prune::Gone::name) {
            s.client.set_program(Some(program.to_string()));
            let label = format!("{name}:{program}");
            states.push(super::export::nothing_set(&mut s, &label, &rm)?);
        }
        s.client.set_program(None);
        // Each as it was looked at: what someone has set since stays.
        for (i, (g, state)) in had.iter().zip(states).enumerate() {
            let which = json!({ "program": g.name(), "state": state });
            if let Err(e) = s.client.call("delete_program", which) {
                super::prune::log("gd proj rm", &had[..i]);
                return Err(e.into());
            }
            crate::used::forget(&path, g.name());
        }
    }
    delete_project(app, &path, || {
        let new = bridge::project_programs(&path);
        match new.first().filter(|_| !force) {
            Some(p) => Err(anyhow!("{name} has a new program: {}", &p[1..])),
            None => Ok(()),
        }
    })?;
    super::prune::log("gd proj rm", &had);
    Ok(message(
        app,
        &format!("deleted project {}", project_name(&path)),
    ))
}

/// Ghidra's files of the project, and gd's, if `may` has no error once no
/// other gd can start a bridge there: a new one holds nothing yet that says
/// it is there.
pub(super) fn delete_project(
    app: &App,
    path: &Path,
    may: impl FnOnce() -> Result<()>,
) -> Result<()> {
    bridge::with_startup_lock(path, &app.config, || {
        may()?;
        delete_files(app, path)
    })
}

fn delete_files(app: &App, path: &Path) -> Result<()> {
    // Stops a running bridge and kills an orphaned one holding the lock.
    bridge::stop_with(path, &app.config, true, false)?;
    if let Some(pid) = bridge::project_lock_holder(path) {
        return Err(anyhow!(
            "project {} is open in another Ghidra ({}); close it first",
            path.display(),
            bridge::holder_name(pid)
        ));
    }
    // Unheld (checked above): a Ghidra project is its .rep, locks and .gpr.
    // That last, which makes it one: what stays can be deleted again.
    let (folder, name) = split_project_path(path);
    for f in ["rep", "lock", "lock~", "gpr"] {
        let p = folder.join(format!("{name}.{f}"));
        let gone = match f {
            "rep" => std::fs::remove_dir_all(&p),
            _ => std::fs::remove_file(&p),
        };
        if let Err(e) = gone
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(anyhow!("cannot delete {}: {e}", tilde(&p)));
        }
    }
    // Bridge state (endpoint, socket, log) for this project.
    if let Ok(dir) = bridge::state_dir(path) {
        let _ = std::fs::remove_dir_all(dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_short() {
        assert_eq!(duration(95), "1m35s");
        assert_eq!(duration(7300), "2h01m");
        assert_eq!(duration(5), "5s");
    }
}
