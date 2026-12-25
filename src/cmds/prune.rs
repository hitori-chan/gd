//! `gd prune`: programs nothing uses any more, or whose file is gone; and
//! the log of what gd deleted.

use std::collections::HashMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{Value as Json, json};

use super::program::{delete_project, projects};
use super::{message, note, shell_word};
use crate::app::{App, Session};
use crate::bridge::{self, project_name};
use crate::cli::{Commands, PruneArgs};
use crate::config::tilde;
use crate::{used, workspace};
use anyhow::Result;

const DAY: u64 = 86400;

/// A program deleted, or that would be.
pub(super) struct Gone {
    project: PathBuf,
    program: String,
    file: Option<PathBuf>,
    used: SystemTime,
    size: u64,
    why: String,
    /// Its file was deleted.
    gone: bool,
}

impl Gone {
    pub fn program(project: &Path, program: &str) -> Self {
        let u = used::of(project, program);
        Self {
            project: project.to_path_buf(),
            program: program.trim_start_matches('/').to_string(),
            gone: u.gone(),
            file: u.file,
            used: u.at,
            size: u.size,
            why: String::new(),
        }
    }

    pub fn project(project: &Path) -> Vec<Self> {
        bridge::project_programs(project)
            .iter()
            .map(|p| Self::program(project, p))
            .collect()
    }

    pub fn name(&self) -> &str {
        &self.program
    }

    fn key(&self) -> (PathBuf, String) {
        (self.project.clone(), self.program.clone())
    }

    fn row(&self) -> Json {
        let mut r = json!({
            "name": self.program,
            "project": project_name(&self.project),
            "size": self.size,
            "used": ago(self.used),
            "why": self.why,
        });
        if let Some(f) = &self.file {
            r["file"] = json!(tilde(f));
        }
        r
    }
}

pub fn prune(app: &App, a: &PruneArgs, full: &Commands) -> Result<String> {
    let mut found = Vec::new();
    for project in projects(app) {
        found.extend(Gone::project(&project).into_iter().filter_map(|mut g| {
            g.why = why(&g, a)?;
            Some(g)
        }));
    }
    let mut found = chosen(app, full, found)?;
    let before = found.len();
    let mut open: HashMap<PathBuf, bool> = HashMap::new();
    found.retain(|g| {
        !*open
            .entry(g.project.clone())
            .or_insert_with(|| is_open(&g.project))
    });
    if found.len() < before {
        let n = programs(before - found.len());
        note(app, &format!("{n} open in Ghidra: kept"));
    }
    let list = |found: &[Gone]| {
        let rows: Vec<Json> = found.iter().map(Gone::row).collect();
        let (_, show) = app.local_plan(full)?.split();
        let rows = json!({ "rows": rows });
        super::finish(app, show, rows, app.output_format(None))
    };
    let what = |found: &[Gone]| {
        let size: u64 = found.iter().map(|g| g.size).sum();
        format!("{}, {}", programs(found.len()), bytes(size))
    };
    let asks = !a.yes && !a.dry_run && !found.is_empty();
    if a.dry_run || asks && !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        let how = if asks { ": --yes does it" } else { "" };
        let work = if a.force || found.is_empty() {
            ""
        } else {
            " (one that holds what you set would stay)"
        };
        let line = format!(
            "would delete {}{work}; nothing was deleted{how}",
            what(&found)
        );
        note(app, &line);
        return list(&found);
    }
    if asks {
        super::print(&list(&found)?);
        crate::notes::put(&format!("delete {}? [y/N] ", what(&found)));
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Ok(message(app, "nothing was deleted"));
        }
    }
    let order: Vec<_> = found.iter().map(Gone::key).collect();
    let mut deleted = Vec::new();
    while let Some(first) = found.first() {
        let project = first.project.clone();
        let (here, rest) = found.into_iter().partition(|g| g.project == project);
        found = rest;
        let gone = delete(app, &project, here, a.force);
        log("gd prune", &gone);
        deleted.extend(gone);
    }
    deleted.sort_by_key(|g| order.iter().position(|k| *k == g.key()));
    if asks {
        let line = format!("deleted {}", what(&deleted));
        return Ok(message(app, &line));
    }
    note(app, &format!("deleted {}", what(&deleted)));
    list(&deleted)
}

/// Those the list options pick, in their order: what isn't shown stays.
fn chosen(app: &App, full: &Commands, found: Vec<Gone>) -> Result<Vec<Gone>> {
    const AT: &str = "#";
    let (choose, _) = app.local_plan(full)?.split();
    let rows = found.iter().enumerate().map(|(i, g)| {
        let mut r = g.row();
        r[AT] = json!(i);
        r
    });
    let rows = choose.kept(rows.collect(), false, app.cli.quiet)?;
    let mut found: Vec<Option<Gone>> = found.into_iter().map(Some).collect();
    let at = |r: &Json| usize::try_from(r[AT].as_u64()?).ok();
    Ok(rows
        .iter()
        .filter_map(|r| found.get_mut(at(r)?)?.take())
        .collect())
}

/// A bridge or a Ghidra has the project open.
fn is_open(project: &Path) -> bool {
    bridge::gui_of(project).is_some()
        || matches!(bridge::probe(project), bridge::Probe::Live(_))
        || bridge::project_lock_holder(project).is_some()
        || bridge::is_starting(project)
}

/// Why it would go, if it would.
fn why(g: &Gone, a: &PruneArgs) -> Option<String> {
    if a.gone && g.gone {
        return Some("its file is gone".into());
    }
    let days = SystemTime::now().duration_since(g.used).ok()?.as_secs() / DAY;
    (a.unused? <= days).then(|| format!("unused {days} days"))
}

/// Deletes `there`, programs of one project, but for those that hold work
/// (unless `force`): what went. A project left empty goes too.
fn delete(app: &App, project: &Path, there: Vec<Gone>, force: bool) -> Vec<Gone> {
    let name = project_name(project);
    let mut gone = Vec::new();
    // someone may have opened it while the question waited
    if is_open(project) {
        note(app, &format!("{name}: open in Ghidra: kept"));
        return gone;
    }
    let empty = |programs: usize| {
        bridge::project_programs(project).len() == programs
            && bridge::project_others(project).is_empty()
    };
    let whole = force && empty(there.len());
    if !whole {
        let mut s = match Session::open(app, project.to_path_buf(), None) {
            Ok(s) => s,
            Err(e) => {
                note(app, &format!("{name}: kept: {e:#}"));
                return gone;
            }
        };
        for g in there {
            let label = format!("{name}:{}", g.program);
            match delete_program(&mut s, &label, &g.program, force) {
                Ok(()) => gone.push(g),
                Err(e) => note(app, &format!("kept: {e:#}")),
            }
        }
        drop(s);
        if let Err(e) = bridge::stop(project, &app.config, true) {
            note(app, &format!("{name}: {e:#}"));
        }
    } else {
        gone = there;
    }
    if (whole || !gone.is_empty() && empty(0))
        && let Err(e) = delete_project(app, project, || {
            // someone may open it all the time
            anyhow::ensure!(!is_open(project), "open in Ghidra");
            Ok(())
        })
    {
        note(app, &format!("{name}: kept: {e:#}"));
        if whole {
            return Vec::new();
        }
    }
    for g in &gone {
        used::forget(project, &g.program);
        // Its file can't be opened again; of one unused it can.
        if g.gone
            && app.project_path().is_ok_and(|p| p == project)
            && app.ws.alias(&g.program).is_some()
            && let Err(e) = workspace::remove(&app.ws.alias_file(app.config.cwd()), &g.program)
        {
            note(app, &format!("{}: {e:#}", g.program));
        }
    }
    gone
}

fn delete_program(s: &mut Session, label: &str, program: &str, force: bool) -> Result<()> {
    let mut state = Json::Null;
    if !force {
        s.client.set_program(Some(program.to_string()));
        let set = super::export::nothing_set(s, label, &format!("gd rm {}", shell_word(label)));
        s.client.set_program(None);
        state = set?;
    }
    s.client.call(
        "delete_program",
        json!({ "program": program, "state": state }),
    )?;
    Ok(())
}

/// `<state>/deleted.jsonl` gets a line for each: what it was made from
/// says how to have it again.
pub(super) fn log(command: &str, gone: &[Gone]) {
    let Ok(dir) = bridge::state_base() else {
        return;
    };
    let mut lines = String::new();
    for g in gone {
        let mut l = json!({
            "time": utc(SystemTime::now()),
            "command": command,
            "project": g.project.to_string_lossy(),
            "program": g.program,
            "size": g.size,
            "used": utc(g.used),
        });
        if let Some(f) = &g.file {
            l["file"] = json!(f.to_string_lossy());
        }
        if !g.why.is_empty() {
            l["why"] = json!(g.why);
        }
        lines.push_str(&format!("{l}\n"));
    }
    let file = std::fs::File::options()
        .create(true)
        .append(true)
        .open(dir.join("deleted.jsonl"));
    // what was deleted is, with a line in the log or without
    let _ = file.and_then(|mut f| f.write_all(lines.as_bytes()));
}

fn programs(n: usize) -> String {
    format!("{n} program{}", if n == 1 { "" } else { "s" })
}

fn bytes(n: u64) -> String {
    match n {
        n if n < 1 << 20 => format!("{} KB", n.div_ceil(1 << 10)),
        n if n < 1 << 30 => format!("{} MB", n >> 20),
        n => format!("{:.1} GB", n as f64 / f64::from(1 << 30)),
    }
}

/// `today`, `1 day ago`, `75 days ago`.
pub(super) fn ago(t: SystemTime) -> String {
    match t.elapsed().unwrap_or(Duration::ZERO).as_secs() / DAY {
        0 => "today".into(),
        1 => "1 day ago".into(),
        n => format!("{n} days ago"),
    }
}

/// `2026-12-24T01:02:03Z`.
fn utc(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let (day, s) = (secs / DAY, secs % DAY);
    // Days since 0000-03-01, in eras of 400 years: a leap day ends one.
    let z = day + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_read_as_dates() {
        let at = |s| utc(SystemTime::UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        assert_eq!(at(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(at(1_798_016_465), "2026-12-23T09:01:05Z");
    }

    #[test]
    fn sizes_read_short() {
        assert_eq!(bytes(1), "1 KB");
        assert_eq!(bytes(5 << 20), "5 MB");
        assert_eq!(bytes(3 << 29), "1.5 GB");
    }
}
