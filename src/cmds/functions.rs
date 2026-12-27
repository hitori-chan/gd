//! Code: dis, dec, fn.

use std::path::Path;

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::cli::{Commands, DecArgs, DisArgs, FnCmd};
use crate::cmds::{list, list_plan, message, mutation_output, object_fields, reply, rows_of};
use crate::error::{Code, Error};
use crate::render::Format;
use anyhow::{Context, Result};

pub fn dis(app: &App, s: &mut Session, a: &DisArgs, full: &Commands) -> Result<String> {
    // `A..B`; no name starts with a digit, but a Rust symbol has `..` in it.
    // Eight hex digits are an address, as gd prints it (`fffffe00…`)
    let address = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_digit())
            || s.len() >= 8 && s.bytes().all(|c| c.is_ascii_hexdigit())
    };
    let (from, to) = match a.target.split_once("..") {
        Some((from, to)) if address(from) && !to.is_empty() => {
            if a.end.is_some() || a.num.is_some() || a.context.is_some() {
                return Err(Error::Usage(format!(
                    "{} says where it ends: no --end, -n or -C with it",
                    a.target
                ))
                .into());
            }
            (from, Some(to))
        }
        _ => (a.target.as_str(), a.end.as_deref()),
    };
    let data = s.client.call(
        "disasm",
        json!({
            "target": from,
            "count": a.num,
            "end": to,
            "context": a.context,
        }),
    )?;
    reply(app, full, data, app.output_format(Some(Format::Asm)))
}

pub fn func(app: &App, s: &mut Session, cmd: &FnCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        // The prototype is `fn get`'s: a listing shows it when --fields
        // names it (filters and sorts see it).
        FnCmd::Ls { q, .. } if q.fields.is_none() => {
            let mut plan = app.plan_for(full)?;
            plan.post.fields = Some(crate::plan::Columns::parse("-signature")?);
            list_plan(app, s, plan, "functions", serde_json::Map::new())
        }
        FnCmd::Ls { .. } => list(app, s, full, "functions", serde_json::Map::new()),
        FnCmd::Gaps { handlers, .. } => {
            let mut args = serde_json::Map::new();
            if *handlers {
                args.insert("handlers".into(), json!(true));
            }
            list(app, s, full, "gaps", args)
        }
        FnCmd::Get { target, fields } => {
            let d = s.client.call("function", json!({ "target": target }))?;
            object_fields(app, &d, fields.as_deref())
        }
        FnCmd::Mem {
            targets,
            depth,
            via,
            ..
        } => {
            let data = s.client.call(
                "memory_refs",
                json!({
                    "targets": stdin_targets(targets, "fn mem")?,
                    "depth": depth,
                    "via": via,
                    "timeout_secs": app.each_timeout(),
                }),
            )?;
            reply(app, full, data, fmt)
        }
        FnCmd::Create { targets, end } => {
            let targets = stdin_targets(targets, "fn create")?;
            if end.is_some() && targets.len() > 1 {
                return Err(Error::Usage("--end is one function's: give one ADDR".into()).into());
            }
            let d = s
                .client
                .call("function_create", json!({"targets": targets, "end": end}))?;
            created(app, &rows_of(d))
        }
        FnCmd::Rm { target } => {
            let d = s
                .client
                .call("function_delete", json!({ "target": target }))?;
            mutation_output(fmt, &d, &format!("deleted function {target}"))
        }
        FnCmd::Noret { target, off } => {
            let d = s
                .client
                .call("function_noret", json!({ "target": target, "off": off }))?;
            let mut text = format!(
                "{} {}",
                d["function"].as_str().unwrap_or(target),
                if *off { "returns" } else { "never returns" }
            );
            if let Some(also) = d["also"].as_array() {
                let names: Vec<_> = also.iter().filter_map(Json::as_str).collect();
                text.push_str(&format!("; with it: {}", names.join(", ")));
            }
            mutation_output(fmt, &d, &text)
        }
    }
}

/// What `fn create` made: one function's line, or how many and, as notes,
/// those Ghidra refused. The rows themselves in a data format.
fn created(app: &App, rows: &[Json]) -> Result<String> {
    let fmt = app.output_format(None);
    let field = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).unwrap_or("?").to_string();
    if let [one] = rows {
        let text = format!(
            "created {} at {}",
            field(one, "created"),
            field(one, "address")
        );
        return mutation_output(fmt, one, &text);
    }
    if !fmt.is_human() {
        return Ok(crate::render::render(rows, fmt)?);
    }
    let refused: Vec<String> = (rows.iter().filter(|r| r.get("error").is_some()))
        .map(|r| field(r, "error"))
        .collect();
    some_failed(app, &refused);
    let made = rows.len() - refused.len();
    let s = if made == 1 { "" } else { "s" };
    Ok(format!("created {made} function{s}\n"))
}

/// The first few of what failed, as notes.
fn some_failed(app: &App, why: &[String]) {
    const SAID: usize = 10;
    for w in why.iter().take(SAID) {
        crate::cmds::note(app, w);
    }
    if why.len() > SAID {
        crate::cmds::note(app, &format!("… and {} more", why.len() - SAID));
    }
}

// ── dec ─────────────────────────────────────────────────────────────────────

pub fn dec(app: &App, s: &mut Session, a: &DecArgs) -> Result<String> {
    let targets = match (&a.at, a.targets.is_empty()) {
        (Some(at), true) => vec![at.clone()], // the function holding it
        _ => stdin_targets(&a.targets, "dec")?,
    };
    let fmt = app.output_format(Some(Format::C));
    let view = View::of(a)?;
    let numbered = view.window() && a.out.is_none() && fmt == Format::C;
    let mut dir = a.out.as_deref().filter(|o| is_dir(o)).map(Files::new);
    // One call per 16 functions: a list from a pipe may have thousands, and
    // each function's C may take seconds.
    let mut rows = Vec::new(); // a folder's: those that failed
    for chunk in targets.chunks(16) {
        let d = s.client.call(
            "decompile_multi",
            json!({
                "targets": chunk,
                "timeout_secs": app.decompile_timeout(),
                "line_addrs": view.needs_addrs(),
                "cases": a.case.is_some(),
                "at": a.at,
            }),
        )?;
        for mut r in rows_of(d) {
            if r.get("error").is_some() {
                rows.push(r);
                continue;
            }
            let name = r["name"].as_str().unwrap_or("?").to_string();
            let (code, total) = view.apply(app, &r, &name, numbered)?;
            if total.is_some() {
                r["lines"] = json!(total);
            }
            r["code"] = json!(code);
            if let Some(m) = r.as_object_mut() {
                m.shift_remove("line_addrs");
                m.shift_remove("cases");
                m.shift_remove("at_line");
            }
            match &mut dir {
                Some(d) => d.write(&r)?,
                None => rows.push(r),
            }
        }
    }
    let failed: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            let why = r.get("error")?.as_str().unwrap_or("");
            let name = r["name"].as_str().unwrap_or("?");
            Some(if why.contains(name) {
                why.to_string()
            } else {
                format!("{name}: {why}")
            })
        })
        .collect();
    let made = dir
        .as_ref()
        .map_or(rows.len() - failed.len(), |d| d.names.len());
    if made == 0 && !failed.is_empty() {
        // Nothing decompiled: an error, and FILE stays as it was.
        let tips = rows.iter().filter_map(|r| r.get("hint")?.as_str());
        return Err(Error::hinted(Code::NotFound, failed.join("\n"), tips).into());
    }
    let Some(out) = &a.out else {
        return Ok(crate::render::render(&rows, fmt)?);
    };
    let lines = match &dir {
        Some(d) => d.lines,
        None => write_c(out, &rows)?, // a failed one's reason too, a comment
    };
    let mut done = format!(
        "wrote {} ({made} function{}, {lines} lines)",
        out.display(),
        if made == 1 { "" } else { "s" }
    );
    if !failed.is_empty() {
        done += &format!("; {} failed", failed.len());
        some_failed(app, &failed);
    }
    Ok(message(app, &done))
}

/// The C of `rows` to `out`, its folder made: the lines written.
fn write_c(out: &Path, rows: &[Json]) -> Result<usize> {
    let text = crate::render::render(rows, Format::C)?;
    if let Some(d) = out.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("cannot create {}", d.display()))?;
    }
    std::fs::write(out, &text).with_context(|| format!("cannot write {}", out.display()))?;
    Ok(text.lines().count())
}

/// `dec --out DIR/`: a file per function, as `dec F` prints it, each
/// written as it is made (what a long list made before it was stopped
/// stays).
struct Files<'a> {
    dir: &'a Path,
    names: std::collections::HashSet<String>,
    lines: usize,
}

impl<'a> Files<'a> {
    fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            names: std::collections::HashSet::new(),
            lines: 0,
        }
    }

    fn write(&mut self, r: &Json) -> Result<()> {
        let mut file = file_name(r["name"].as_str().unwrap_or("function"));
        if !self.names.insert(file.clone()) {
            file = format!("{file}@{}", r["address"].as_str().unwrap_or("?"));
            self.names.insert(file.clone());
        }
        self.lines += write_c(&self.dir.join(format!("{file}.c")), std::slice::from_ref(r))?;
        Ok(())
    }
}

/// `cmd -`: the targets on stdin, the first word of each line (what a list
/// prints first: `gd fn ls … | gd dec - --out dir/`).
fn stdin_targets(given: &[String], cmd: &str) -> Result<Vec<String>> {
    if !given.iter().any(|t| t == "-") {
        return Ok(given.to_vec());
    }
    let text = crate::cmds::input_text(None, &format!("{cmd} - reads its targets from stdin"))?;
    let mut out = Vec::new();
    for t in given {
        if t == "-" {
            out.extend(
                text.lines()
                    .filter_map(|l| l.split_whitespace().next())
                    .filter(|w| *w != "no" && !w.starts_with('['))
                    .map(str::to_string),
            );
        } else {
            out.push(t.clone());
        }
    }
    if out.is_empty() {
        return Err(Error::Usage(format!("{cmd} -: nothing on stdin")).into());
    }
    Ok(out)
}

fn is_dir(p: &Path) -> bool {
    p.is_dir() || p.to_string_lossy().ends_with('/')
}

/// A function's name as a file name, which has 255 bytes at most: `/`,
/// spaces and what a shell reads specially become `_`.
fn file_name(name: &str) -> String {
    let mut f: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "_.:~+-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    f.truncate(f.floor_char_boundary(200));
    if f.starts_with('.') || f.starts_with('-') {
        format!("_{f}")
    } else {
        f
    }
}

/// What of a function's C `dec` shows: a window (`--lines`, `--grep`,
/// `--at`, `--case`), each line's address, the locals' declarations or not.
struct View<'a> {
    lines: Option<(usize, Option<usize>)>,
    grep: Option<regex::Regex>,
    at: bool,
    context: Option<usize>,
    addr: bool,
    no_locals: bool,
    a: &'a DecArgs,
}

/// A line shown: its number, its text, marked (`--at`'s); a `--` between
/// groups has no number.
type Shown = (Option<usize>, String, bool);

impl<'a> View<'a> {
    fn of(a: &'a DecArgs) -> Result<Self> {
        let lines = match &a.lines {
            None => None,
            Some(l) => {
                let bad = || {
                    Error::Usage(format!(
                        "--lines {l}: A:B, 1-based line numbers (A: to the end)"
                    ))
                };
                let (lo, hi) = l.split_once(':').ok_or_else(bad)?;
                let lo = if lo.is_empty() {
                    1
                } else {
                    lo.parse().map_err(|_| bad())?
                };
                let hi = if hi.is_empty() {
                    None
                } else {
                    Some(hi.parse().map_err(|_| bad())?)
                };
                Some((lo, hi))
            }
        };
        let grep = match &a.grep {
            None => None,
            Some(g) => Some(
                regex::RegexBuilder::new(g)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| Error::Usage(format!("--grep {g}: {e}")))?,
            ),
        };
        Ok(Self {
            lines,
            grep,
            at: a.at.is_some(),
            context: a.context,
            addr: a.addr,
            no_locals: a.no_locals,
            a,
        })
    }

    /// Line numbers are for moving a window of the C: the whole C is
    /// plain, as grep and diff want it.
    fn window(&self) -> bool {
        self.lines.is_some() || self.grep.is_some() || self.at || self.a.case.is_some()
    }

    fn needs_addrs(&self) -> bool {
        self.addr
    }

    /// `r`'s C as shown, and its number of lines when some are left out.
    fn apply(
        &self,
        app: &App,
        r: &Json,
        name: &str,
        numbered: bool,
    ) -> Result<(String, Option<usize>)> {
        let raw = r["code"].as_str().unwrap_or_default();
        // The C as dec prints it, its blank lines around trimmed: the
        // markup's line numbers (`line_addrs`, `at_line`) count them.
        let skew = raw.len() - raw.trim_start_matches('\n').len();
        let code = raw.trim_matches('\n');
        let all: Vec<&str> = code.lines().collect();
        let addrs: Vec<Option<String>> = r
            .get("line_addrs")
            .and_then(Json::as_array)
            .map(|ls| {
                ls.iter()
                    .map(|l| l.get(0).and_then(Json::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let addr_of = |i: usize| addrs.get(i + skew).cloned().flatten();
        let locals = if self.no_locals {
            crate::cmds::locals::block(&all)
        } else {
            0..0
        };
        let keep: Vec<usize> = (0..all.len()).filter(|i| !locals.contains(i)).collect();
        if !(self.window() || self.addr || self.no_locals || self.a.raw) {
            return Ok((crate::cmds::locals::by_type(&all).join("\n"), None));
        }
        let mut shown: Vec<Shown> = Vec::new();
        if self.at {
            let Some(line) = r.get("at_line").and_then(Json::as_u64) else {
                crate::cmds::note(
                    app,
                    &format!(
                        "{} is in no statement of {name}'s C",
                        self.a.at.as_deref().unwrap_or("?")
                    ),
                );
                return Ok((String::new(), Some(all.len())));
            };
            let at = (line as usize).saturating_sub(1 + skew);
            let c = self.context.unwrap_or(3);
            let pos = keep.iter().position(|&i| i >= at).unwrap_or(0);
            let (lo, hi) = (
                pos.saturating_sub(c),
                (pos + c).min(keep.len().saturating_sub(1)),
            );
            for &i in &keep[lo..=hi.max(lo).min(keep.len().saturating_sub(1))] {
                shown.push((Some(i + 1), all[i].to_string(), i == at));
            }
        } else if let Some(want) = &self.a.case {
            let values = case_values(r, skew);
            let cut = crate::cases::cut(&all, &keep, &values, want, name);
            if let Some(n) = &cut.note {
                crate::cmds::note(app, n);
            }
            let mut prev: Option<usize> = None;
            for i in cut.groups.into_iter().flatten() {
                if prev.is_some_and(|p| i != p + 1) {
                    shown.push((None, "--".into(), false));
                }
                shown.push((Some(i + 1), all[i].to_string(), cut.marked.contains(&i)));
                prev = Some(i);
            }
        } else {
            let mut units: Vec<usize> = keep.clone();
            if let Some((lo, hi)) = self.lines {
                let hi = hi.unwrap_or(all.len());
                units.retain(|&i| lo <= i + 1 && i < hi);
                if units.is_empty() {
                    crate::cmds::note(
                        app,
                        &format!(
                            "--lines {}: {name}'s C has {} lines",
                            self.a.lines.as_deref().unwrap_or(""),
                            all.len()
                        ),
                    );
                }
            }
            match &self.grep {
                None => shown.extend(
                    units
                        .iter()
                        .map(|&i| (Some(i + 1), all[i].to_string(), false)),
                ),
                Some(rx) => {
                    let c = self.context.unwrap_or(0);
                    let hits: Vec<usize> = (0..units.len())
                        .filter(|&j| rx.is_match(all[units[j]]))
                        .collect();
                    if hits.is_empty() {
                        crate::cmds::note(
                            app,
                            &format!(
                                "--grep {}: no line of {name}'s C matches",
                                self.a.grep.as_deref().unwrap_or("")
                            ),
                        );
                    }
                    let mut want: Vec<usize> = hits
                        .iter()
                        .flat_map(|&j| j.saturating_sub(c)..=(j + c).min(units.len() - 1))
                        .collect();
                    want.sort_unstable();
                    want.dedup();
                    let mut prev: Option<usize> = None;
                    for j in want {
                        // groups of context, as grep -C
                        if c > 0 && prev.is_some_and(|p| j != p + 1) {
                            shown.push((None, "--".into(), false));
                        }
                        let i = units[j];
                        shown.push((Some(i + 1), all[i].to_string(), false));
                        prev = Some(j);
                    }
                }
            }
        }
        let width = addrs.iter().flatten().map(String::len).max().unwrap_or(8);
        let text: Vec<String> = shown
            .iter()
            .map(|(n, line, marked)| {
                if n.is_none() {
                    return line.clone();
                }
                let mut prefix = String::new();
                if numbered {
                    prefix.push(if *marked { '>' } else { ' ' });
                    prefix.push_str(&format!("{:>4}  ", n.unwrap_or(0)));
                }
                if self.addr {
                    let a = n.and_then(|n| addr_of(n - 1)).unwrap_or_default();
                    prefix.push_str(&format!("{a:<width$}  "));
                }
                format!("{prefix}{line}")
            })
            .collect();
        let numbered_lines = shown.iter().filter(|s| s.0.is_some()).count();
        let total = (numbered_lines != all.len()).then_some(all.len());
        Ok((text.join("\n"), total))
    }
}

/// The case labels' values by line (`cases`: 1-based, `skew` blank lines
/// before the C's first); a `default` may have several.
fn case_values(r: &Json, skew: usize) -> std::collections::HashMap<usize, Vec<u64>> {
    let rows = r.get("cases").and_then(Json::as_array);
    let label = |c: &Json| {
        let line = usize::try_from(c.get(0)?.as_u64()?).ok()?;
        let value = c.get(1)?.as_str()?.strip_prefix("0x")?;
        Some((
            line.checked_sub(1 + skew)?,
            u64::from_str_radix(value, 16).ok()?,
        ))
    };
    let mut out = std::collections::HashMap::<usize, Vec<u64>>::new();
    for (line, value) in rows.into_iter().flatten().filter_map(label) {
        out.entry(line).or_default().push(value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_plain() {
        assert_eq!(file_name("Foo::bar"), "Foo::bar");
        assert_eq!(file_name("operator<<"), "operator__");
        assert_eq!(file_name(".init"), "_.init");
        assert_eq!(file_name(&"猫".repeat(100)), "猫".repeat(66));
    }
}
