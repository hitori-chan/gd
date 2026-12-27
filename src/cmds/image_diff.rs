//! `diff images`: two builds of a kernelcache, image by image, from the
//! files alone: no Ghidra.

use std::path::PathBuf;

use anyhow::Result;
use rda_common::kcdiff;

use crate::app::App;
use crate::cli::Commands;
use crate::cmds::{note, rows, shell_word};
use crate::error::{Code, Error};
use crate::kc;

/// The kernelcache file `name` is, or the one that program was opened from
/// (`None`: this program's).
fn kernelcache(app: &App, name: Option<&str>) -> Result<PathBuf> {
    let not = |what: &str| -> anyhow::Error {
        Error::hinted(
            Code::BadArgs,
            format!("{what} is not a kernelcache, nor opened from one"),
            ["diff images compares two kernelcache files; diff prog matches any two programs"],
        )
        .into()
    };
    // An alias says its file: no project is needed for that.
    let alias = name.or(app.ws.default.as_deref());
    if let Some((alias, e)) = alias.and_then(|n| Some((n, app.ws.alias(n)?))) {
        return if kc::is(&e.file) {
            Ok(e.file.clone())
        } else {
            Err(not(alias))
        };
    }
    if let Some(name) = name {
        let file = app.config.cwd().join(name);
        if file.is_file() {
            return if kc::is(&file) {
                Ok(file)
            } else {
                Err(not(name))
            };
        }
    }
    let t = name.map_or_else(|| app.db(), |n| app.resolve(n))?;
    let entry = t.alias.as_deref().and_then(|a| app.ws.alias(a));
    entry
        .filter(|e| kc::is(&e.file))
        .map(|e| e.file.clone())
        .ok_or_else(|| not(&t.label()))
}

/// Which images of a kernelcache another build changed, the most changed
/// first, or the functions of one it did.
pub fn diff(app: &App, other: &str, image: Option<&str>, full: &Commands) -> Result<String> {
    app.local_plan(full)?; // a bad filter fails before the work
    let (here, there) = (
        kernelcache(app, app.cli.db.as_deref())?,
        kernelcache(app, Some(other))?,
    );
    if here.canonicalize().ok() == there.canonicalize().ok() {
        return Err(
            Error::Usage("diff images --vs OTHER: OTHER is this kernelcache".into()).into(),
        );
    }
    let (a, b) = kcdiff::read(&here, &there).map_err(|e| Error::Usage(e.to_string()))?;
    let format = app.output_format(None);
    if let Some(name) = image {
        let name = kc::named(&kcdiff::either(&a, &b), name)?;
        let c = kcdiff::compare(a.functions(name), b.functions(name));
        note(
            app,
            &format!(
                "{name}: {} functions the same, {} changed, {} only here, {} only in {other}",
                c.same,
                c.changed.len(),
                c.only_a.len(),
                c.only_b.len()
            ),
        );
        let found = kcdiff::functions(&c, |at| format!("FUN_{at:08x}"));
        return rows(app, full, found, format);
    }
    let c = kcdiff::images(&a, &b);
    note(
        app,
        &format!(
            "{} images in both: {} differ, {} have the same code (what it reads, strings and tables, isn't compared); `gd diff images IMAGE --vs {}` lists one's functions",
            c.both,
            c.differ,
            c.both - c.differ,
            shell_word(other),
        ),
    );
    rows(app, full, c.rows, format)
}
