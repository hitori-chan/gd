//! `gd cfg`: the layered configuration (`crate::config`).

use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use crate::app::App;
use crate::cli::CfgCmd;
use crate::config::{KEYS, Layer, Source, env_name, spec, tilde};
use anyhow::Result;

use crate::render::Format;

fn found(r: crate::Result<(PathBuf, String)>) -> (String, String) {
    match r {
        Ok((p, src)) => (p.display().to_string(), format!("found: {src}")),
        Err(e) => (String::new(), format!("not found: {e}")),
    }
}

/// Effective value and source of `key`; the Ghidra install as discovered
/// when not configured.
fn effective(app: &App, key: &str) -> (String, String) {
    match key {
        "install_dir" if app.config.lookup(key).is_none() => {
            found(app.ghidra().map(|g| (g.dir, g.source)))
        }
        _ => app
            .config
            .effective(key)
            .map_or_else(Default::default, |(v, s)| (v, s.to_string())),
    }
}

fn rows(app: &App) -> Vec<Json> {
    KEYS.iter()
        .map(|k| {
            let (value, source) = effective(app, k.name);
            json!({"key": k.name, "value": value, "source": source, "env": env_name(k.name), "about": k.doc})
        })
        .collect()
}

pub fn config(app: &App, cmd: Option<&CfgCmd>) -> Result<String> {
    match cmd.unwrap_or(&CfgCmd::Ls) {
        CfgCmd::Ls => {
            let fmt = app.output_format(None);
            let rows = rows(app);
            if !matches!(fmt, Format::Table | Format::Compact) {
                return Ok(crate::render::render(&rows, fmt)?);
            }
            let cell = |r: &Json, k: &str| match r[k].as_str() {
                Some("") | None => "-".to_string(),
                Some(s) => crate::render::cell(s),
            };
            let kw = KEYS.iter().map(|k| k.name.len()).max().unwrap_or(0);
            let vw = rows
                .iter()
                .map(|r| cell(r, "value").len())
                .max()
                .unwrap_or(0);
            let mut out = String::new();
            for r in &rows {
                out.push_str(&format!(
                    "{:kw$}  {:vw$}  {}\n",
                    cell(r, "key"),
                    cell(r, "value"),
                    cell(r, "source")
                ));
            }
            // The JDK is Ghidra's own choice (support/launch.properties
            // JAVA_HOME_OVERRIDE, else what its launcher saved or found).
            let (jdk, src) = found(app.jdk().map(|j| (j.home, j.source)));
            out.push_str(&format!("{:kw$}  {jdk:vw$}  {src}\n", "(jdk)"));
            let local = app.config.workspace_shown();
            out.push_str(&format!(
                "\nglobal {}, workspace {local}; env GD_<KEY> (. → _) overrides them\n",
                file_state(&app.config.global.path)
            ));
            Ok(out)
        }
        CfgCmd::Get { key } => {
            spec(key)?;
            Ok(crate::render::cell(&effective(app, key).0) + "\n")
        }
        CfgCmd::Set { key, value, local } => {
            let layer = app.config.writable(*local);
            layer.set(key, value)?;
            if let Some(n) = shadowed(app, key, &layer) {
                crate::cmds::note(app, &n);
            }
            Ok(format!("{key} = {value} in {}\n", tilde(&layer.path)))
        }
        CfgCmd::Unset { key, local } => {
            let (mut from, mut all) = (Vec::new(), Vec::new());
            for layer in app.config.unsettable(*local) {
                let file = tilde(&layer.path);
                if layer.unset(key)? {
                    from.push(file.clone());
                }
                all.push(file);
            }
            if from.is_empty() {
                spec(key)?;
                return Ok(format!("{key} is not set in {}\n", all.join(" or ")));
            }
            Ok(format!("unset {key} in {}\n", from.join(" and ")))
        }
    }
}

fn file_state(p: &Path) -> String {
    if p.exists() {
        tilde(p)
    } else {
        format!("{} (not created)", tilde(p))
    }
}

/// What hides the value just written, if anything.
fn shadowed(app: &App, key: &str, written: &Layer) -> Option<String> {
    match app.config.lookup(key) {
        Some((_, Source::Env(var))) => Some(format!("{var} overrides it")),
        Some((_, Source::File(p))) if p != written.path && p != app.config.global.path => {
            Some(format!("{} overrides it here", tilde(&p)))
        }
        _ => None,
    }
}
