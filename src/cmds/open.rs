//! `gd open`: a file imported, or the program an earlier import made.

use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::bridge::{self, Start};
use crate::cli::OpenArgs;
use crate::cmds::images::{self, Input};
use crate::cmds::program::rel_to_cwd;
use crate::cmds::{message, object, shell_word};
use crate::config::tilde;
use crate::error::{Code, Error, GOES_ON};
use crate::used;
use crate::workspace::{self, Entry, Part};
use anyhow::{Context, Result, anyhow};

pub fn open(app: &App, session: &mut Option<Session>, a: &OpenArgs) -> Result<String> {
    let given = a.file.as_ref().map(|f| app.config.cwd().join(f));
    // A file: import it (or open the program an alias made of it). A part
    // is of a file, or of the one an alias names.
    let part = a
        .arch
        .as_ref()
        .map(|_| ("--arch ARCH", "a slice"))
        .or(a.kext.as_ref().map(|_| ("--kext BUNDLE", "a kext")))
        .or(a.image.as_ref().map(|_| ("--image IMAGE", "an image")));
    let of_alias = || {
        let name = a
            .file
            .as_ref()
            .filter(|_| part.is_some())?
            .to_string_lossy();
        app.ws.alias(&name).map(|e| e.file.clone())
    };
    if let Some(file) = given.filter(|f| f.is_file()).or_else(of_alias) {
        let file = file
            .canonicalize()
            .with_context(|| format!("cannot resolve {}", file.display()))?;
        let entry = images::entry(app, a, file)?;
        return import(app, session, a, &entry, None);
    }
    if let Some((option, part)) = part {
        let what = match &a.file {
            Some(f) => format!("{option} is {part} of a file, and {} is none", f.display()),
            None => format!("{option} is {part} of a file: which one?"),
        };
        return Err(Error::hinted(Code::BadArgs, what, [format!("gd open FILE {option}")]).into());
    }
    let t = match &a.file {
        Some(name) => app.resolve(&name.to_string_lossy())?,
        None => app.db()?,
    };
    let known = t.alias.as_deref();
    let entry = known
        .and_then(|al| app.ws.alias(al))
        .filter(|e| e.file.is_file());
    if let Some(name) = a.name.as_deref().filter(|n| Some(*n) != known) {
        let entry = entry.ok_or_else(|| {
            Error::hinted(
                Code::BadArgs,
                format!("--name {name}: {} has no file here to import", t.label()),
                [format!(
                    "`gd open FILE --name {}` imports one under it",
                    shell_word(name)
                )],
            )
        })?;
        return import(app, session, a, entry, None);
    }
    if let Some(entry) = entry {
        return import(app, session, a, entry, known);
    }
    if a.fresh {
        let why = format!("--fresh: no file for {}", t.label());
        let tip = ["`gd open FILE --fresh` imports a file again"];
        return Err(Error::hinted(Code::BadArgs, why, tip).into());
    }
    loaded_once(a, &t.label())?;
    let s = session.insert(Session::open(app, t.project.clone(), t.program.clone())?);
    let (d, _) = info(s)?;
    there(app, s, a, &t.label(), d)
}

/// What the bridge says of the program, and the hash of its file.
fn info(s: &mut Session) -> Result<(Json, Option<String>)> {
    let meta = json!({ "detail": "meta" });
    let mut d = s.client.call_behind("program_info", meta)?;
    let mut sha = None;
    if let Some(d) = d.as_object_mut() {
        d.remove("state");
        sha = d.remove("sha256");
    }
    let sha = sha.and_then(|s| s.as_str().map(str::to_string));
    Ok((d, sha))
}

/// A program that is there, `d` of it known: opened, or analysed again.
fn there(app: &App, s: &mut Session, a: &OpenArgs, label: &str, mut d: Json) -> Result<String> {
    if !a.analyze {
        return opened(app, label, "opened", &d);
    }
    let r = s
        .client
        .call("analyze", json!({"save": true, "recover": !a.no_recover}))
        .map_err(|e| {
            goes_on(
                e,
                "analysis",
                label,
                &format!("gd open {}", shell_word(label)),
            )
        })?;
    merge_recovery(&mut d, &r);
    d["functions"] = r.get("functions").cloned().unwrap_or(d["functions"].take());
    opened(app, label, "analyzed", &d)
}

/// The error for a job that goes on without gd, with what waits for it.
fn goes_on(e: Error, what: &str, label: &str, open: &str) -> Error {
    let Error::GoesOn { job, .. } = e else {
        return e;
    };
    Error::hinted(
        Code::Cancelled,
        format!("stopped by SIGTERM: the {what} of {label} goes on in the bridge (job {job})"),
        [format!("`{open}` waits for it"), GOES_ON.to_string()],
    )
}

/// `--language`, `--base` and `--btf` say how a file is loaded: an error for
/// a program that is, which would keep what it has.
fn loaded_once(a: &OpenArgs, label: &str) -> Result<()> {
    let given = match (&a.language, &a.btf) {
        (None, None) => return Ok(()),
        (None, Some(_)) => "--btf is",
        _ => "--language and --base are",
    };
    Err(Error::hinted(
        Code::BadArgs,
        format!("{label} is imported already: {given} for an import"),
        ["--fresh imports the file again, without its names, types and comments"],
    )
    .into())
}

/// Import `entry` into the workspace's project under its alias, or open
/// the program an earlier import made of it.
fn import(
    app: &App,
    session: &mut Option<Session>,
    a: &OpenArgs,
    entry: &Entry,
    known: Option<&str>,
) -> Result<String> {
    let known = known.or_else(|| app.ws.alias_of(entry));
    let alias = match (&a.name, known) {
        (Some(n), _) => n.clone(),
        (None, Some(k)) => k.to_string(),
        (None, None) => {
            let short = workspace::alias_for(entry);
            let taken = app.ws.alias(&short).is_some_and(|e| !e.is(entry));
            let long = workspace::long_alias_for(entry);
            // `tool.so` next to `tool.exe`; a second `tool` needs a name
            if taken && app.ws.alias(&long).is_none() {
                long
            } else {
                short
            }
        }
    };
    workspace::check_alias(&alias)?;
    let ws_file = app.ws.alias_file(app.config.cwd());
    let opening = Opening {
        app,
        a,
        entry,
        known: known == Some(alias.as_str()),
        alias,
        own: ws_file.ends_with(workspace::LOCAL) && !ws_file.exists(),
        ws_file,
    };
    if let Some(other) = app.ws.alias(&opening.alias).filter(|e| !e.is(entry)) {
        let (alias, other) = (&opening.alias, app.ws.show_entry(other));
        let why = format!("{alias} already names {other} in this workspace");
        return Err(Error::hinted(Code::BadArgs, why, [opening.another_alias()]).into());
    }
    loop {
        if let Some(said) = opening.run(session)? {
            return Ok(said);
        }
    }
}

/// `gd open` of a file, or a part of one, as the program `alias`.
struct Opening<'a> {
    app: &'a App,
    a: &'a OpenArgs,
    entry: &'a Entry,
    alias: String,
    /// The workspace has the alias, for this very entry.
    known: bool,
    ws_file: PathBuf,
    /// That is one's own file, from now on beside the shared one.
    own: bool,
}

impl Opening<'_> {
    /// None: another gd was faster, with this program or with the project.
    /// It is to be looked at again.
    fn run(&self, session: &mut Option<Session>) -> Result<Option<String>> {
        let Self {
            app,
            a,
            entry,
            alias,
            ..
        } = self;
        // The project: the `project` setting, else one named after the
        // workspace's directory, written to the workspace file.
        let (name, new) = match app.config.project() {
            Some(p) => (p, false),
            None => (free_project(app, self.dir(), &entry.file)?, true),
        };
        let project = app.project_at(&name)?;
        let btf = match &a.btf {
            Some(f) => {
                let f = app.config.cwd().join(f);
                Some(
                    f.canonicalize()
                        .with_context(|| format!("cannot resolve {}", f.display()))?,
                )
            }
            None => None,
        };
        let exists = self.is_in(&project);
        let (made, seen) = (used::of(&project, alias), used::seen(&entry.file));
        let of = made.entry().filter(|_| exists);
        // As its mark says. That the workspace has it may be of a program
        // that is another's in the project, or that has moved with it.
        let same = of.as_ref().is_some_and(|of| of.is(entry));
        let is_anothers = || {
            let of = of.as_ref().map(|of| app.ws.show_entry(of));
            self.anothers(&name, of.as_deref().unwrap_or("another file"))
        };
        if !self.known && !same && of.is_some() && made.seen.is_some() {
            return Err(is_anothers());
        }
        let import = !exists || a.fresh;
        if !import {
            loaded_once(a, alias)?;
        }
        let unsure = if import {
            exists && !self.known && !same
        } else {
            !same || made.seen.is_none() || made.seen != seen
        };
        let input = (import || unsure).then(|| images::input(app, a, entry, &project));
        // Of one that is there the file may be gone wrong since.
        let input = match input {
            Some(Err(e)) if import || !self.known && !same => return Err(e),
            input => input,
        };
        let live = bridge::ensure(
            &project,
            || app.toolchain(),
            Start {
                program: exists.then(|| alias.clone()),
                create: true,
            },
            &app.config,
            app.cli.quiet,
        )?;
        let s = session.insert(Session::from_live(live, project.clone(), app));
        s.client.set_program(Some(alias.clone()));
        if !exists && self.is_in(&project) {
            return Ok(None);
        }
        let mut d = Json::Null;
        if !import || unsure {
            let sha;
            (d, sha) = info(s)?;
            if unsure && let Some(input) = &input {
                match self.is_of(input, sha.as_deref()) {
                    Ok(true) => used::made(&project, alias, entry, seen.as_deref()),
                    Ok(false) if self.known || same => self.changed(same),
                    Ok(false) => return Err(is_anothers()),
                    Err(_) if import => return Err(self.anothers(&name, "a file gd doesn't know")),
                    Err(e) => self.no_telling(&e),
                }
            }
        }
        if !import {
            if new {
                workspace::set_project(&self.ws_file, &name)?;
            }
            self.record()?;
            used::mark(&project, alias);
            return there(app, s, a, alias, d).map(Some);
        }
        let Some(input) = input.transpose()? else {
            unreachable!("an import has its input");
        };
        let mut under_way = None;
        if new {
            // Whose is the project by now? No gd is between that and the mark.
            let free = bridge::with_startup_lock(&project, &app.config, || {
                let free = exists || anothers(&project, self.dir(), &entry.file).is_none();
                if free && !exists {
                    under_way = used::UnderWay::begin(&project, alias, entry);
                }
                Ok(free)
            })?;
            if !free {
                return Ok(None);
            }
            workspace::set_project(&self.ws_file, &name)?;
        } else if !exists {
            under_way = used::UnderWay::begin(&project, alias, entry);
        }
        let (aside, state) = if exists {
            super::export::set_aside(s, alias)?
        } else {
            (None, Json::Null)
        };
        s.client.set_program(None);
        let imported = s.client.call(
            "import",
            json!({
                "path": input.path.to_string_lossy(),
                "origin": entry.file.to_string_lossy(),
                "program": alias,
                "replace": exists,
                "state": state,
                "analyze": !a.no_analyze,
                "recover": !a.no_recover,
                "language": a.language,
                "base": a.base,
                "btf": btf,
            }),
        );
        s.client.set_program(Some(alias.clone()));
        let failed = matches!(&imported, Err(Error::Wire(e)) if e.from_bridge);
        if failed && let Some(under_way) = under_way {
            under_way.failed();
        }
        if let Some(aside) = aside {
            aside.end(s, &imported);
        }
        if failed && !exists && self.is_in(&project) {
            return Ok(None);
        }
        if matches!(imported, Err(Error::Timeout(_))) {
            input.leave();
        }
        let r = imported.map_err(|e| {
            let name = a.name.as_ref();
            let name = name.map_or(String::new(), |n| format!(" --name {}", shell_word(n)));
            goes_on(e, "import", alias, &format!("{}{name}", self.command()))
        })?;
        used::made(&project, alias, entry, seen.as_deref());
        self.record()?;
        let mut d = json!({"program": alias});
        for k in [
            "language",
            "imagebase",
            "analyzed",
            "functions",
            "symbols",
            "strings",
        ] {
            if let Some(v) = r.get(k) {
                d[k] = v.clone();
            }
        }
        merge_recovery(&mut d, &r);
        opened(app, alias, "imported", &d).map(Some)
    }

    /// The workspace's directory.
    fn dir(&self) -> &Path {
        self.ws_file.parent().unwrap_or(Path::new("/"))
    }

    fn is_in(&self, project: &Path) -> bool {
        bridge::project_programs(project).contains(&format!("/{}", self.alias))
    }

    /// Whether what is there to import has the hash `sha`, the program's. An
    /// error: there is no telling.
    fn is_of(&self, input: &Result<Input>, sha: Option<&str>) -> Result<bool> {
        let input = input.as_ref().map_err(|e| anyhow!("{e:#}"))?;
        let sha = sha.context("it has no hash of its file")?;
        let is = |file: &Path| -> Result<bool> {
            let now = crate::files::sha256(file)
                .with_context(|| format!("cannot read {}", file.display()))?;
            Ok(now == sha)
        };
        // a fat file --language loaded is all of it
        let whole = self.entry.part == Part::Whole && input.path != self.entry.file;
        Ok(is(&input.path)? || whole && is(&self.entry.file)?)
    }

    /// The workspace has the alias now, and a note says so if it hadn't.
    fn record(&self) -> Result<()> {
        let (app, ws_file) = (self.app, &self.ws_file);
        workspace::add(ws_file, &self.alias, self.entry)?;
        if !self.known {
            let ws = workspace::Workspace::load(ws_file.parent())?;
            crate::cmds::note(
                app,
                &format!(
                    "{} = {} in {}",
                    self.alias,
                    ws.show_entry(self.entry),
                    rel_to_cwd(app, ws_file)
                ),
            );
        }
        if self.own && ws_file.exists() && !rda_common::git::ignores(ws_file) {
            let (shared, own) = (workspace::FILE, workspace::LOCAL);
            crate::cmds::note(
                app,
                &format!("git tracks {shared}, which stays as it is: add {own} to .gitignore"),
            );
        }
        Ok(())
    }

    /// The file, and the part of it, as `gd open` takes them.
    fn command(&self) -> String {
        let part = self.entry.field();
        let part = part.map_or(String::new(), |(k, v)| format!(" --{k} {}", shell_word(v)));
        let file = self.entry.file.to_string_lossy();
        format!("gd open {}{part}", shell_word(&file))
    }

    fn another_alias(&self) -> String {
        let open = self.command();
        format!("`{open} --name ALIAS` imports it under another alias")
    }

    /// The program is of `what`, for all gd knows, and not this workspace's.
    fn anothers(&self, project: &str, what: &str) -> anyhow::Error {
        let alias = &self.alias;
        let db = shell_word(&format!("{project}:{alias}"));
        Error::hinted(
            Code::BadArgs,
            format!("project {project} has a program {alias} made of {what}"),
            [self.another_alias(), format!("`-d {db}` is that program")],
        )
        .into()
    }

    /// The program opens, and isn't of the file as that is now.
    fn changed(&self, same: bool) {
        let (alias, shown) = (&self.alias, self.app.ws.show_entry(self.entry));
        let (what, again) = if same {
            let what = format!("{shown} has changed since {alias} was imported");
            (what, " again")
        } else {
            (format!("{alias} isn't made of {shown} as it is now"), "")
        };
        let how = format!("`{} --fresh` imports it{again}", self.command());
        crate::cmds::note(self.app, &format!("{what}: {how}"));
    }

    fn no_telling(&self, why: &anyhow::Error) {
        let (alias, shown) = (&self.alias, self.app.ws.show_entry(self.entry));
        let what = format!("no telling whether {alias} is made of {shown}: {why:#}");
        crate::cmds::note(self.app, &what);
    }
}

/// The recovery's counts in an import's or analysis's reply.
fn merge_recovery(d: &mut Json, r: &Json) {
    for (k, v) in r.as_object().into_iter().flatten() {
        if k.ends_with("_added")
            || k.ends_with("_removed")
            || k.ends_with("_joined")
            || k == "jump_tables"
            || k == "tail_calls"
            || k == "import_stubs"
            || k == "pointers"
            || k == "addresses"
            || k == "never_return"
            || k == "outlined"
            || k == "relocations_applied"
            || k == "classes_typed"
            || k.starts_with("go_")
            || k.starts_with("btf_")
            || k == "dispatch_tables"
            || k == "rust_literals"
            || k == "registers"
            || k == "linux_flows"
            || k.ends_with("_named")
        {
            d[k] = v.clone();
        }
    }
}

/// `imported kext: AARCH64:LE:64:AppleSilicon, 2713 functions (recovery:
/// …)`, or the reply's object in a data format.
fn opened(app: &App, alias: &str, what: &str, d: &Json) -> Result<String> {
    if !app.output_format(None).is_human() {
        return object(app, d);
    }
    let lang = d.get("language").and_then(Json::as_str).unwrap_or("?");
    let mut line = format!("{what} {alias}: {lang}");
    if let Some(n) = d.get("functions").and_then(Json::as_u64) {
        line.push_str(&format!(", {n} functions"));
    }
    if d.get("analyzed") == Some(&Json::Bool(false)) {
        line.push_str(" (not analyzed)");
    }
    let fixed: Vec<String> = [
        ("functions_added", "functions added"),
        ("functions_joined", "joined"),
        ("functions_removed", "removed"),
        ("jump_tables", "jump tables"),
        ("tail_calls", "tail calls out of it"),
        ("import_stubs", "import stubs"),
        ("pointers", "pointers"),
        ("addresses", "addresses referred to"),
        ("never_return", "never return"),
        ("outlined", "parts the compiler outlined"),
        ("relocations_applied", "relocations applied"),
        ("vtables_named", "vtables named"),
        ("classes_typed", "classes typed"),
        ("registers", "device registers"),
        ("linux_flows", "flows by Linux's tables"),
        ("btf_types", "types by BTF"),
        ("btf_prototypes", "prototypes by BTF"),
        ("go_functions", "Go functions named"),
        ("go_prototypes", "Go prototypes"),
        ("go_tags", "Go tags"),
        ("rust_literals", "Rust literals"),
        ("strings_added", "strings"),
        ("dispatch_tables", "dispatch tables"),
        ("external_methods_named", "external methods named"),
        ("system_calls_named", "system calls named"),
    ]
    .iter()
    .filter_map(|(k, w)| {
        let n = d.get(*k).and_then(Json::as_u64).filter(|&n| n > 0)?;
        Some(format!("{n} {w}"))
    })
    .collect();
    if !fixed.is_empty() {
        line.push_str(&format!("; recovery: {}", fixed.join(", ")));
    }
    Ok(message(app, &line))
}

/// The project for a new workspace in `dir` whose first program is made of
/// `file`: named after the directory, `NAME-2` and on when that one is
/// another workspace's.
fn free_project(app: &App, dir: &Path, file: &Path) -> Result<String> {
    let name = project_for(dir)?;
    let mut free = name.clone();
    let mut has = None;
    for n in 2.. {
        let Some(other) = anothers(&app.project_at(&free)?, dir, file) else {
            break;
        };
        has.get_or_insert(other);
        free = format!("{name}-{n}");
    }
    if let Some(other) = has {
        let what = format!("the project is {free}: {name} has {}", tilde(&other));
        crate::cmds::note(app, &what);
    }
    Ok(free)
}

/// A file the project has a program of, when the project isn't of a
/// workspace in `dir`, whose own file may be lost: `file` is none of its
/// files, and none is below `dir`. None, too, when no file is known.
fn anothers(project: &Path, dir: &Path, file: &Path) -> Option<PathBuf> {
    let files = used::files(project);
    let own = files.iter().any(|f| f == file || f.starts_with(dir));
    files.into_iter().next().filter(|_| !own)
}

/// A project name for a workspace in `dir`: its name. Never `~` or `/`
/// (a project there would serve every directory below).
fn project_for(dir: &Path) -> Result<String> {
    let refuse = || {
        Error::hinted(
            Code::BadArgs,
            format!("no project for {}", tilde(dir)),
            ["`gd cfg set project NAME --local` names one"],
        )
    };
    if dir.parent().is_none() || dirs::home_dir().as_deref() == Some(dir) {
        return Err(refuse().into());
    }
    let name: String = bridge::project_name(dir)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let name = name.trim_start_matches(['.', '_']).to_string();
    if name.is_empty() {
        return Err(refuse().into());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_projects_are_named_after_their_directory() {
        assert_eq!(project_for(Path::new("/w/agx gpu")).unwrap(), "agx_gpu");
        assert_eq!(project_for(Path::new("/w/.hidden")).unwrap(), "hidden");
        assert!(project_for(Path::new("/")).is_err());
        if let Some(home) = dirs::home_dir() {
            assert!(project_for(&home).is_err());
        }
    }
}
