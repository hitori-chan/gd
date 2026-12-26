//! `diff fn|data|prog|addr`: compare code and bytes across programs and
//! projects.

use anyhow::{Result, anyhow};
use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::cli::{Commands, DiffCmd, DiffDataArgs, DiffFnArgs};
use crate::cmds::{matches, message, moved, note, on_other, rows, tree};
use crate::error::Error;
use crate::render::{Format, printable};
use rda_common::textdiff::{self, Op};

pub fn diff(app: &App, s: &mut Session, cmd: &DiffCmd, full: &Commands) -> Result<String> {
    match cmd {
        DiffCmd::Fn(a) => match a.depth {
            Some(n) => tree::diff_tree(app, s, a, n, full),
            None => diff_functions(app, s, a),
        },
        DiffCmd::Data(a) if a.vs.is_none() && a.vs_addr.is_none() => {
            Err(Error::Usage("diff data needs --vs OTHER or --vs-addr ADDR".into()).into())
        }
        DiffCmd::Data(a) if a.as_.is_some() => diff_values(app, s, a, full),
        DiffCmd::Data(a) => diff_data(app, s, a, full),
        DiffCmd::Addr { targets, vs, .. } => moved::diff_addresses(app, s, targets, vs, full),
        DiffCmd::Prog { vs, .. } => diff_programs(app, s, vs, full),
        DiffCmd::Images { .. } => unreachable!("it takes no session"),
    }
}

/// Every function of both programs: matched, or in one alone.
fn diff_programs(app: &App, s: &mut Session, other: &str, full: &Commands) -> Result<String> {
    app.local_plan(full)?; // a bad filter fails before the work
    let p = matches::pair(app, s, other)?;
    let n = p.counts();
    let mut said = format!("{} matched ({} changed", n.matched, n.changed);
    if n.numbers > 0 {
        said += &format!(", {} of them in numbers alone", n.numbers);
    }
    said += &format!("), {} only here, {} only in {other}", n.here, n.there);
    if n.imports != [0, 0] {
        let [here, there] = n.imports;
        said += &format!("; imports: {here} only here, {there} only in {other}");
    }
    if n.weak > 0 {
        said += &format!(
            "; {} matched with confidence < 0.5: check them (-f 'confidence < 0.5')",
            n.weak
        );
    }
    note(app, &said);
    rows(app, full, p.rows(), app.output_format(None))
}

/// The runs of bytes that differ in LEN bytes at ADDR, here and in --vs
/// (or at --vs-addr): offset, address, size, both sides' bytes.
fn diff_data(app: &App, s: &mut Session, a: &DiffDataArgs, full: &Commands) -> Result<String> {
    let read = |s: &mut Session, at: &str| -> Result<(String, Vec<u8>)> {
        let d = s
            .client
            .call("memory_read", json!({"address": at, "size": a.len}))?;
        let hex = d.get("hex").and_then(Json::as_str).unwrap_or("");
        let bytes = (0..hex.len() / 2)
            .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
            .collect();
        Ok((
            d.get("address")
                .and_then(Json::as_str)
                .unwrap_or(at)
                .to_string(),
            bytes,
        ))
    };
    let (addr_a, ba) = read(s, &a.address)?;
    let other_at = a.vs_addr.clone().unwrap_or_else(|| addr_a.clone());
    let (_, (addr_b, bb)) = on_other(app, s, a.vs.as_deref(), |s| read(s, &other_at))?;
    let n = ba.len().min(bb.len());
    if n < a.len {
        note(
            app,
            &format!(
                "this side has {} bytes there, the other {}: the first {n} are compared",
                ba.len(),
                bb.len()
            ),
        );
    }
    let at = |base: &str, off: usize| {
        u64::from_str_radix(base, 16).map_or_else(
            |_| format!("{base}+{off:#x}"),
            |b| format!("{:0w$x}", b + off as u64, w = base.len()),
        )
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let out: Vec<Json> = byte_runs(&ba, &bb)
        .into_iter()
        .map(|(off, n)| {
            json!({
                "offset": format!("{off:#x}"),
                "address": at(&addr_a, off),
                "other_address": (addr_b != addr_a).then(|| at(&addr_b, off)),
                "size": n,
                "bytes": hex(&ba[off..off + n]),
                "other_bytes": hex(&bb[off..off + n]),
            })
        })
        .collect();
    if out.is_empty() {
        return Ok(message(app, &format!("the {n} bytes are the same")));
    }
    rows(app, full, out, app.output_format(None))
}

/// `diff data --as TYPE`: value by value; pointers compare by what they
/// point to (`target`), else by value.
fn diff_values(app: &App, s: &mut Session, a: &DiffDataArgs, full: &Commands) -> Result<String> {
    let ty = a.as_.as_deref().unwrap_or("ptr");
    let read = |s: &mut Session, at: &str| -> Result<Vec<Json>> {
        let d = s.client.call(
            "memory_read",
            json!({"address": at, "size": a.len, "as": ty}),
        )?;
        Ok(crate::cmds::rows_of(d))
    };
    let key = |r: &Json| -> String {
        r.get("target")
            .or_else(|| r.get("value"))
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .unwrap_or_default()
    };
    let ra = read(s, &a.address)?;
    let other_at = a.vs_addr.clone().unwrap_or_else(|| {
        ra.first()
            .and_then(|r| r.get("address"))
            .and_then(Json::as_str)
            .unwrap_or(&a.address)
            .to_string()
    });
    let (_, rb) = on_other(app, s, a.vs.as_deref(), |s| read(s, &other_at))?;
    let pick = |r: &Json, k: &str| r.get(k).cloned().unwrap_or(Json::Null);
    let out: Vec<Json> = ra
        .iter()
        .zip(rb.iter())
        .filter(|(x, y)| key(x) != key(y))
        .map(|(x, y)| {
            json!({
                "offset": pick(x, "offset"),
                "address": pick(x, "address"),
                "value": key(x),
                "other_address": pick(y, "address"),
                "other_value": key(y),
            })
        })
        .collect();
    if out.is_empty() {
        let n = ra.len().min(rb.len());
        return Ok(message(app, &format!("the {n} values are the same")));
    }
    rows(app, full, out, app.output_format(None))
}

/// Maximal runs of differing bytes as (offset, len), over the length both
/// have.
fn byte_runs(a: &[u8], b: &[u8]) -> Vec<(usize, usize)> {
    let n = a.len().min(b.len());
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for i in 0..n {
        if a.get(i) == b.get(i) {
            continue;
        }
        match runs.last_mut() {
            Some((off, len)) if *off + *len == i => *len += 1,
            _ => runs.push((i, 1)),
        }
    }
    runs
}

/// One decompiled side of a function diff.
struct Side {
    program: String,
    name: String,
    entry: String,
    code: String,
}

impl Side {
    fn from_decompile(program: String, target: &str, d: &Json) -> Result<Self> {
        if let Some(err) = d.get("error").and_then(Json::as_str) {
            return Err(anyhow!("decompile {target}: {err}"));
        }
        let field = |k: &str| d.get(k).and_then(Json::as_str).unwrap_or("").to_string();
        Ok(Self {
            program,
            name: field("name"),
            entry: field("address"),
            code: field("code"),
        })
    }

    fn label(&self) -> String {
        format!("{}:{}@{}", self.program, self.name, self.entry)
    }

    fn meta(&self) -> Json {
        json!({"program": self.program, "name": self.name, "address": self.entry})
    }
}

/// How alike two functions' C is: the share of their lines both have, and
/// the lines only one has.
pub(super) struct Alike {
    pub similarity: f64,
    pub added: usize,
    pub removed: usize,
}

impl Alike {
    pub fn of(a: &str, b: &str) -> Self {
        let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
        Self::by(&textdiff::diff(&a, &b))
    }

    fn by(ops: &[Op]) -> Self {
        let (added, removed, same) = ops.iter().fold((0, 0, 0), |(a, r, s), op| match op {
            Op::Add(_) => (a + 1, r, s),
            Op::Del(_) => (a, r + 1, s),
            Op::Same(..) => (a, r, s + 1),
        });
        let total = added + removed + 2 * same;
        let similarity = if total == 0 {
            1.0
        } else {
            (2.0 * same as f64 / total as f64 * 1000.0).round() / 1000.0
        };
        Self {
            similarity,
            added,
            removed,
        }
    }
}

/// Function diff: A in the current program; B in the same program, another
/// program of the project (per-request `prog`, the bridge's current program
/// untouched), or another project (its own bridge).
fn diff_functions(app: &App, s: &mut Session, a: &DiffFnArgs) -> Result<String> {
    let b_target = match (&a.b, &a.vs) {
        (Some(b), _) => b.clone(),
        (None, Some(_)) => a.a.clone(),
        (None, None) => {
            return Err(Error::Usage(
                "diff fn needs FUNC_B, or --vs OTHER to compare FUNC across programs".into(),
            )
            .into());
        }
    };
    let here = s.program_name().unwrap_or_else(|| "?".into());
    let decompile = |s: &mut Session, target: &str| -> Result<Json> {
        Ok(s.client.call(
            "decompile",
            json!({"target": target, "timeout_secs": app.decompile_timeout()}),
        )?)
    };
    let da = decompile(s, &a.a).map_err(|e| e.context(here.clone()))?;
    let side_a = Side::from_decompile(here.clone(), &a.a, &da)?;
    let (prog_b, d) = on_other(app, s, a.vs.as_deref(), |s| decompile(s, &b_target))?;
    let side_b = Side::from_decompile(prog_b, &b_target, &d)?;

    let prep = |code: &str| -> String {
        if a.normalize {
            normalize_c(code)
        } else {
            code.to_string()
        }
    };
    let (ca, cb) = (prep(&side_a.code), prep(&side_b.code));
    let (la, lb): (Vec<&str>, Vec<&str>) = (ca.lines().collect(), cb.lines().collect());
    let ops = textdiff::diff(&la, &lb);
    let Alike {
        similarity,
        added,
        removed,
    } = Alike::by(&ops);
    let hunks = textdiff::hunks(&la, &lb, &ops, a.unified);
    let fmt = app.output_format(None);
    if matches!(fmt, Format::Json | Format::Jsonl) {
        let mut doc = json!({
            "a": side_a.meta(),
            "b": side_b.meta(),
            "similarity": similarity,
            "added": added,
            "removed": removed,
        });
        // No diff with --stat, nor for identical functions.
        if !a.stat && !hunks.is_empty() {
            doc["diff"] = json!(hunks);
        }
        return crate::cmds::mutation_output(fmt, &doc, "");
    }
    let summary = format!(
        "{} vs {}: similarity {similarity:.3}, +{added} -{removed}\n",
        side_a.label(),
        side_b.label()
    );
    let summary = printable(&summary);
    if a.stat {
        return Ok(summary.into_owned());
    }
    if added == 0 && removed == 0 {
        return Ok(format!("identical: {summary}"));
    }
    let mut out = format!("--- {}\n+++ {}\n", side_a.label(), side_b.label());
    for l in hunks {
        out.push_str(&l);
        out.push('\n');
    }
    Ok(printable(&out).into_owned())
}

/// Mask what a relink or a new version changes without changing logic:
/// address suffixes of Ghidra auto-names (`FUN_fffffe0008ea3980` →
/// `FUN_*`, `PTR_name_0010…` → `PTR_name_*`), address-sized hex constants
/// (8+ digits → `0x*`), and decompiler-generated variable names
/// (`uVar12`, `local_28`, `auStack_48`), renumbered `vN` in order of first
/// use so the same dataflow lines up even when numbering shifts.
pub(super) fn normalize_c(code: &str) -> String {
    static RES: std::sync::OnceLock<[regex::Regex; 3]> = std::sync::OnceLock::new();
    let [auto, konst, var] = RES.get_or_init(|| {
        [
            r"\b([A-Za-z_][A-Za-z0-9_~]*?)_(?:0x)?[0-9a-fA-F]{8,16}\b",
            r"\b0x[0-9a-fA-F]{8,16}\b",
            r"\b(?:[a-z]{1,6}Var\d+|local_[0-9a-f]+|[a-z]{0,3}Stack_[0-9a-f]+)\b",
        ]
        .map(|r| regex::Regex::new(r).expect("static regex"))
    });
    let code = auto.replace_all(code, "${1}_*");
    let code = konst.replace_all(&code, "0x*");
    let mut ids: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    var.replace_all(&code, |c: &regex::Captures| {
        let next = ids.len() + 1;
        format!("v{}", ids.entry(c[0].to_string()).or_insert(next))
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::{byte_runs, normalize_c};

    #[test]
    fn byte_runs_merge_and_clamp() {
        assert_eq!(byte_runs(b"abcdef", b"abXYeZ"), vec![(2, 2), (5, 1)]);
        assert!(byte_runs(b"same", b"same").is_empty());
        // A length mismatch past the shorter side is not sliceable: dropped.
        assert_eq!(byte_runs(b"ab", b"aXcd"), vec![(1, 1)]);
    }

    #[test]
    fn normalize_masks_addresses() {
        assert_eq!(
            normalize_c(
                "FUN_fffffe0008ea3980(PTR_foo_fffffe0007c4e0b0, 0xfffffe0007c4e0b0, 0x10);"
            ),
            "FUN_*(PTR_foo_*, 0x*, 0x10);"
        );
        // Auto variables renumber by first use: same dataflow, same text.
        assert_eq!(
            normalize_c("uVar7 = f(local_28);\nlocal_28 = uVar7 + auStack_48[0];"),
            normalize_c("uVar2 = f(local_30);\nlocal_30 = uVar2 + auStack_10[0];")
        );
        assert_eq!(normalize_c("param_1 = this;"), "param_1 = this;");
    }
}
