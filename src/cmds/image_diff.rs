//! `diff images`: two builds of a kernelcache, image by image, from the
//! files alone: no Ghidra.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use serde_json::{Value as Json, json};

use crate::app::App;
use crate::cli::Commands;
use crate::cmds::{note, rows, shell_word};
use crate::error::{Code, Error};
use crate::kc;
use crate::kcdiff::{self, Cache, Change, Compared, Function};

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
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| Cache::read(&here));
        let b = Cache::read(&there);
        (a.join().expect("a reader panicked"), b)
    });
    let (a, b) = (a?, b?);
    let (both, only_a, only_b) = kcdiff::images(&a, &b);
    if let Some(name) = image {
        let all: Vec<&str> = both.iter().chain(&only_a).chain(&only_b).copied().collect();
        let name = kc::named(&all, name)?;
        let c = kcdiff::compare(a.functions(name), b.functions(name));
        return one_image(app, name, c, other, full);
    }
    let mut out = Vec::new();
    for (name, c) in compared(&a, &b, &both) {
        if c.changed.is_empty() && c.only_a.is_empty() && c.only_b.is_empty() {
            continue;
        }
        let numbers = c
            .changed
            .iter()
            .filter(|(_, _, c)| matches!(c, Change::Numbers(_)))
            .count();
        out.push(json!({
            "image": name,
            "changed": c.changed.len() - numbers,
            "numbers": numbers,
            "only_here": c.only_a.len(),
            "only_there": c.only_b.len(),
            "functions": c.changed.len() + c.only_a.len() + c.same,
        }));
    }
    let differ = out.len();
    let most = |r: &Json| {
        let n = |k: &str| r[k].as_u64().unwrap_or(0);
        (
            n("changed") + n("only_here") + n("only_there"),
            n("numbers"),
        )
    };
    out.sort_by_key(|r| std::cmp::Reverse(most(r))); // then by name, as they came
    for (names, only, cache) in [(&only_a, "this", &a), (&only_b, "other", &b)] {
        for name in names {
            let n = cache.functions(name).len();
            out.push(json!({"image": name, "only": only, "functions": n}));
        }
    }
    note(
        app,
        &format!(
            "{} images in both: {differ} differ, {} have the same code (what it reads, strings and tables, isn't compared); `gd diff images IMAGE --vs {}` lists one's functions",
            both.len(),
            both.len() - differ,
            shell_word(other),
        ),
    );
    rows(app, full, out, app.output_format(None))
}

/// Each of `images` compared, in order, several at a time.
fn compared<'a>(a: &Cache, b: &Cache, images: &[&'a str]) -> Vec<(&'a str, Compared)> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8);
    let mut out: Vec<(usize, Compared)> = std::thread::scope(|s| {
        let work = || {
            let mut mine = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(name) = images.get(i) else {
                    return mine;
                };
                mine.push((i, kcdiff::compare(a.functions(name), b.functions(name))));
            }
        };
        let threads: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        let done = threads
            .into_iter()
            .map(|t| t.join().expect("a comparison panicked"));
        done.flatten().collect()
    });
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(i, c)| (images[i], c)).collect()
}

/// The functions of one image that differ: those one side has alone, then
/// the least alike.
fn one_image(app: &App, name: &str, c: Compared, other: &str, full: &Commands) -> Result<String> {
    let at = |f: &Function| format!("{:08x}", f.address);
    let label = |f: &Function| {
        f.name
            .as_deref()
            .map_or_else(|| format!("FUN_{}", at(f)), readable)
    };
    let mut out = Vec::new();
    for f in &c.only_a {
        out.push(json!({"name": label(f), "address": at(f), "only": "this", "size": f.size()}));
    }
    for f in &c.only_b {
        out.push(
            json!({"other": label(f), "other_address": at(f), "only": "other", "size": f.size()}),
        );
    }
    let (n, same) = (c.changed.len(), c.same);
    let mut changed: Vec<_> = c
        .changed
        .into_iter()
        .map(|(f, g, how)| {
            let numbers = matches!(how, Change::Numbers(_));
            (numbers, f.similarity(&g), f, g, how)
        })
        .collect();
    changed.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)));
    for (_, similarity, f, g, how) in changed {
        let (changed, numbers) = match &how {
            Change::Code => ("code", None),
            Change::Calls => ("calls", None),
            Change::Numbers(n) => ("numbers", Some(pairs(n))),
        };
        let mut row = json!({
            "name": label(&f),
            "address": at(&f),
            "other": Some(label(&g)).filter(|g| f.name.is_none() || *g != label(&f)),
            "other_address": at(&g),
            "similarity": (similarity * 1000.0).round() / 1000.0,
            "changed": changed,
            "numbers": numbers,
            "size": f.size(),
        });
        if let Json::Object(fields) = &mut row {
            fields.retain(|_, v| !v.is_null());
        }
        out.push(row);
    }
    note(
        app,
        &format!(
            "{name}: {same} functions the same, {n} changed, {} only here, {} only in {other}",
            c.only_a.len(),
            c.only_b.len()
        ),
    );
    rows(app, full, out, app.output_format(None))
}

/// The first few numbers a build changed: `0x10 -> 0x11, … 3 more`.
fn pairs(all: &[(String, String)]) -> String {
    let mut said: Vec<String> = all
        .iter()
        .take(4)
        .map(|(a, b)| format!("{a} -> {b}"))
        .collect();
    if all.len() > 4 {
        said.push(format!("… {} more", all.len() - 4));
    }
    said.join(", ")
}

/// A symbol as gd prints it: a C++ one demangled, without parameters, and
/// with what a compiler adds to a copy (`.cold.1`).
fn readable(symbol: &str) -> String {
    let options = cpp_demangle::DemangleOptions::new()
        .no_params()
        .no_return_type();
    let base = symbol.strip_suffix("_vfpthunk_").unwrap_or(symbol);
    let base = base.split_once('.').map_or(base, |(b, _)| b);
    base.strip_prefix('_')
        .filter(|s| s.starts_with("_Z"))
        .and_then(|s| cpp_demangle::Symbol::new(s).ok())
        .and_then(|s| s.demangle_with_options(&options).ok())
        .map_or_else(
            || symbol.to_string(),
            |name| format!("{name}{}", &symbol[base.len()..]),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_as_gd_prints_them() {
        for (symbol, name) in [
            ("__ZN3Foo3barEi", "Foo::bar"),
            ("__ZN3FooD1Ev.cold.1", "Foo::~Foo.cold.1"),
            ("_IOLog", "_IOLog"),
        ] {
            assert_eq!(readable(symbol), name);
        }
    }
}
