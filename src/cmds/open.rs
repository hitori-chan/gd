//! `gd open`: a file imported, or the program an earlier import made.

use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::bridge::{self, Start};
use crate::cli::OpenArgs;
use crate::cmds::program::rel_to_cwd;
use crate::cmds::{images, message, object, shell_word};
use crate::config::tilde;
use crate::error::{Code, Error};
use crate::used;
use crate::workspace::{self, Entry};
use anyhow::{Context, Result};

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
    let missing = || {
        known.is_some_and(|al| !bridge::project_programs(&t.project).contains(&format!("/{al}")))
    };
    if a.fresh || entry.is_some() && missing() {
        let entry = entry.ok_or_else(|| {
            Error::hinted(
                Code::BadArgs,
                format!("--fresh: no file for {}", t.label()),
                ["`gd open FILE --fresh` imports a file again"],
            )
        })?;
        return import(app, session, a, entry, known);
    }
    loaded_once(a, &t.label())?;
    let s = session.insert(Session::open(app, t.project.clone(), t.program.clone())?);
    let mut d = s.client.call("program_info", json!({ "detail": "meta" }))?;
    if a.analyze {
        let r = s
            .client
            .call("analyze", json!({"save": true, "recover": !a.no_recover}))?;
        merge_recovery(&mut d, &r);
        d["functions"] = r.get("functions").cloned().unwrap_or(d["functions"].take());
    }
    let what = if a.analyze { "analyzed" } else { "opened" };
    opened(app, &t.label(), what, &d)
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
    let ws_file = app.ws.alias_file(app.config.cwd());
    // one's own file, from now on beside the shared one
    let own = ws_file.ends_with(workspace::LOCAL) && !ws_file.exists();
    let known = known.or_else(|| app.ws.alias_of(entry)).map(str::to_string);
    let alias = match (&a.name, &known) {
        (Some(n), _) => n.clone(),
        (None, Some(k)) => k.clone(),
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
    let another_alias = || {
        let part = entry
            .field()
            .map_or(String::new(), |(k, v)| format!(" --{k} {}", shell_word(v)));
        format!(
            "`gd open {}{part} --name ALIAS` imports it under another alias",
            shell_word(&entry.file.to_string_lossy())
        )
    };
    if let Some(other) = app.ws.alias(&alias).filter(|e| !e.is(entry)) {
        let other = app.ws.show_entry(other);
        let why = format!("{alias} already names {other} in this workspace");
        return Err(Error::hinted(Code::BadArgs, why, [another_alias()]).into());
    }
    // The project: the `project` setting, else one named after the
    // workspace's directory, written to the workspace file.
    let (name, new) = match app.config.project() {
        Some(p) => (p, false),
        None => {
            let dir = ws_file.parent().unwrap_or(Path::new("/"));
            (free_project(app, dir, &entry.file)?, true)
        }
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
    let exists = bridge::project_programs(&project).contains(&format!("/{alias}"));
    // One this workspace has no alias for may be another's in the project,
    // made of another file. (One it has may have moved with it.)
    if exists
        && known.as_deref() != Some(alias.as_str())
        && let Some(file) = used::of(&project, &alias).file
        && file != entry.file
    {
        let db = shell_word(&format!("{name}:{alias}"));
        return Err(Error::hinted(
            Code::BadArgs,
            format!(
                "project {name} has a program {alias} made of {}",
                tilde(&file)
            ),
            [another_alias(), format!("`-d {db}` is that program")],
        )
        .into());
    }
    let input = if exists && !a.fresh {
        loaded_once(a, &alias)?;
        None
    } else {
        Some(images::input(app, a, entry, &project)?)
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
    if new {
        workspace::set_project(&ws_file, &name)?;
    }
    let record = |app: &App| -> Result<()> {
        workspace::add(&ws_file, &alias, entry)?;
        used::mark(&project, &alias, Some(&entry.file));
        if known.as_deref() != Some(alias.as_str()) {
            let ws = workspace::Workspace::load(ws_file.parent())?;
            crate::cmds::note(
                app,
                &format!(
                    "{alias} = {} in {}",
                    ws.show_entry(entry),
                    rel_to_cwd(app, &ws_file)
                ),
            );
        }
        if own && ws_file.exists() && !workspace::ignored(&ws_file) {
            let (shared, own) = (workspace::FILE, workspace::LOCAL);
            crate::cmds::note(
                app,
                &format!("git tracks {shared}, which stays as it is: add {own} to .gitignore"),
            );
        }
        Ok(())
    };
    let Some(input) = input else {
        // Imported before: open it (analysis again only when asked).
        record(app)?;
        let mut d = s.client.call("program_info", json!({ "detail": "meta" }))?;
        if a.analyze {
            let r = s
                .client
                .call("analyze", json!({"save": true, "recover": !a.no_recover}))?;
            merge_recovery(&mut d, &r);
            d["functions"] = r.get("functions").cloned().unwrap_or(d["functions"].take());
        }
        let what = if a.analyze { "analyzed" } else { "opened" };
        return opened(app, &alias, what, &d);
    };
    let (aside, state) = if exists {
        super::export::set_aside(s, &alias)?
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
    if let Some(aside) = aside {
        aside.end(s, &imported);
    }
    let r = imported?;
    record(app)?;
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
    opened(app, &alias, "imported", &d)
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
    let files: Vec<PathBuf> = bridge::project_programs(project)
        .iter()
        .filter_map(|p| used::of(project, p).file)
        .collect();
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
