//! `diff fn FUNC --vs OTHER --depth N`: a function and those it calls, in
//! two builds, by the C of each.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow};
use serde_json::{Value as Json, json};

use super::diff::{Alike, normalize_c};
use super::{matches, note, on_other, rows, rows_of};
use crate::app::{App, Session};
use crate::cli::{Commands, DiffFnArgs};
use crate::matching::pair::Pair;

/// A function of a tree: its address as printed, its name, how many calls
/// deep it is.
#[derive(Debug, Clone, PartialEq)]
struct Node {
    at: String,
    name: String,
    depth: u64,
}

/// A function of one tree or of both.
#[derive(Debug, PartialEq)]
struct Row {
    here: Option<Node>,
    there: Option<Node>,
}

pub fn diff_tree(
    app: &App,
    s: &mut Session,
    a: &DiffFnArgs,
    depth: u32,
    full: &Commands,
) -> Result<String> {
    let other = a.vs.as_deref().unwrap_or_default();
    let here = tree(s, &a.a, depth)?;
    let p = matches::pair(app, s, other)?;
    let root = here.first().and_then(|n| p.of(p.here.read(&n.at)?));
    let target = match (&a.b, root) {
        (Some(b), _) => b.clone(),
        (None, Some(m)) if !m.weak() => p.there.print(m.b),
        _ => a.a.clone(),
    };
    let (_, there) = on_other(app, s, Some(other), |s| tree(s, &target, depth))?;
    let pairs = paired(&p, here, there);
    let of = |side: fn(&Row) -> Option<&Node>| -> Vec<String> {
        pairs
            .iter()
            .filter(|r| both(r))
            .filter_map(|r| Some(side(r)?.at.clone()))
            .collect()
    };
    let (ta, tb) = (of(|r| r.here.as_ref()), of(|r| r.there.as_ref()));
    let ca = decompiled(app, s, &ta, &HashMap::new())?;
    let names = names(&p);
    let (_, cb) = on_other(app, s, Some(other), |s| decompiled(app, s, &tb, &names))?;
    let mut out = Vec::new();
    let mut same = 0;
    for r in &pairs {
        match row(r, &ca, &cb) {
            Some(row) => out.push(row),
            None => same += 1,
        }
    }
    note(
        app,
        &format!(
            "{same} of the {} functions the same, their C normalized",
            pairs.len()
        ),
    );
    rows(app, full, out, app.output_format(None))
}

fn both(r: &Row) -> bool {
    r.here.is_some() && r.there.is_some()
}

/// `func`, then those it calls, `depth` calls deep, each once.
fn tree(s: &mut Session, func: &str, depth: u32) -> Result<Vec<Node>> {
    let node = |r: &Json, depth: u64| -> Option<Node> {
        Some(Node {
            at: r["address"].as_str()?.to_string(),
            name: r["name"].as_str()?.to_string(),
            depth,
        })
    };
    let root = s.client.call("function", json!({"target": func}))?;
    let mut out = vec![node(&root, 0).ok_or_else(|| anyhow!("{func}: no function"))?];
    let callees = s.client.call(
        "graph_callees",
        json!({"target": func, "depth": depth, "limit": 0}),
    )?;
    let mut seen: HashSet<String> = HashSet::from([out[0].at.clone()]);
    for r in rows_of(callees) {
        if let Some(n) = node(&r, r["depth"].as_u64().unwrap_or(1))
            && seen.insert(n.at.clone())
        {
            out.push(n);
        }
    }
    Ok(out)
}

/// The two trees as one: the roots pair whatever they are, the rest as
/// matched, an import with no code here by its name; those the other tree
/// lacks alone.
fn paired(p: &Pair, here: Vec<Node>, there: Vec<Node>) -> Vec<Row> {
    let mut left: HashMap<String, usize> = there
        .iter()
        .enumerate()
        .map(|(i, n)| (n.at.clone(), i))
        .collect();
    let root = there.first().map(|n| n.at.clone());
    let imports: HashMap<&str, &str> = there
        .iter()
        .filter(|n| {
            p.there
                .read(&n.at)
                .is_none_or(|at| p.there.function(at).is_none())
        })
        .map(|n| (n.name.as_str(), n.at.as_str()))
        .collect();
    let to = |i: usize, n: &Node| -> Option<String> {
        if i == 0 {
            return root.clone();
        }
        let at = p
            .here
            .read(&n.at)
            .filter(|at| p.here.function(*at).is_some());
        let Some(at) = at else {
            return imports.get(n.name.as_str()).map(ToString::to_string);
        };
        let m = p.of(at).filter(|m| !m.weak())?;
        Some(p.there.print(m.b)).filter(|at| Some(at) != root.as_ref())
    };
    let mut out: Vec<Row> = here
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            let other = to(i, &n).and_then(|at| left.remove(&at));
            Row {
                here: Some(n),
                there: other.map(|j| there[j].clone()),
            }
        })
        .collect();
    let mut rest: Vec<usize> = left.into_values().collect();
    rest.sort_unstable();
    out.extend(rest.into_iter().map(|j| Row {
        here: None,
        there: Some(there[j].clone()),
    }));
    out
}

/// The names here of the functions matched, by the ones they have there: a
/// function named in one build alone changed no caller of it.
fn names(p: &Pair) -> HashMap<&str, &str> {
    let mut m: HashMap<&str, Option<&str>> = HashMap::new();
    for (f, g) in p
        .matches
        .iter()
        .filter(|m| !m.weak())
        .filter_map(|m| Some((p.here.function(m.a)?, p.there.function(m.b)?)))
    {
        let one = m.entry(&g.name).or_insert(Some(&f.name));
        if *one != Some(&f.name) {
            *one = None; // a name of several
        }
    }
    m.into_iter()
        .filter_map(|(there, here)| Some((there, here?)))
        .collect()
}

/// C with the functions in it named as `names` has them.
fn renamed(code: &str, names: &HashMap<&str, &str>) -> String {
    static NAME: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let name = NAME.get_or_init(|| {
        regex::Regex::new(r"[A-Za-z_][\w$]*(?:::~?[\w$]+)*").expect("static regex")
    });
    name.replace_all(code, |c: &regex::Captures| {
        names.get(&c[0]).copied().unwrap_or(&c[0]).to_string()
    })
    .into_owned()
}

/// The normalized C of each function, by address, those in `names` under
/// the name it has for them; none for one that has no C.
fn decompiled(
    app: &App,
    s: &mut Session,
    at: &[String],
    names: &HashMap<&str, &str>,
) -> Result<HashMap<String, String>> {
    if at.is_empty() {
        return Ok(HashMap::new());
    }
    let d = s.client.call(
        "decompile_multi",
        json!({"targets": at, "timeout_secs": app.decompile_timeout()}),
    )?;
    // a row for each, in order
    let each = at.iter().zip(rows_of(d));
    Ok(each
        .filter_map(|(at, r)| {
            let code = renamed(r["code"].as_str()?, names);
            Some((at.clone(), normalize_c(&code)))
        })
        .collect())
}

/// What differs; None: nothing.
fn row(r: &Row, ca: &HashMap<String, String>, cb: &HashMap<String, String>) -> Option<Json> {
    let node = r.here.as_ref().or(r.there.as_ref())?;
    let one = |status: &str| json!({"name": node.name, "depth": node.depth, "status": status});
    let (Some(x), Some(y)) = (&r.here, &r.there) else {
        return Some(one(if r.here.is_some() {
            "only here"
        } else {
            "only there"
        }));
    };
    match (ca.get(&x.at), cb.get(&y.at)) {
        // an import on both sides
        (None, None) => None,
        (None, Some(_)) => Some(one("no C here")),
        (Some(_), None) => Some(one("no C there")),
        (Some(cx), Some(cy)) => {
            let c = Alike::of(cx, cy);
            (c.added + c.removed > 0).then(|| {
                json!({
                    "name": node.name,
                    "depth": node.depth,
                    "status": "changed",
                    "similarity": c.similarity,
                    "added": c.added,
                    "removed": c.removed,
                })
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching::evidence::Step;
    use crate::matching::pair::{Item, Match, Side};

    fn nodes(v: &[(u64, u64)]) -> Vec<Node> {
        v.iter()
            .map(|(at, depth)| Node {
                at: format!("{at:08x}"),
                name: format!("f{at:x}"),
                depth: *depth,
            })
            .collect()
    }

    fn m(a: u64, b: u64, confidence: f64) -> Match {
        Match {
            a,
            b,
            step: Step::Calls,
            similarity: 1.0,
            confidence,
            changed: false,
            numbers: false,
            renamed: false,
            runs: Vec::new(),
        }
    }

    #[test]
    fn a_function_matched_has_one_name() {
        let side = |v: &[(u64, &str)]| Side {
            functions: v
                .iter()
                .map(|(at, name)| Item {
                    at: *at,
                    name: name.to_string(),
                    symbols: Vec::new(),
                    import: None,
                    given: false,
                })
                .collect(),
            ..Side::default()
        };
        let p = Pair {
            here: side(&[(1, "A::init"), (2, "log"), (3, "x"), (4, "y"), (5, "weak")]),
            there: side(&[
                (1, "FUN_00100000"),
                (2, "log_line"),
                (3, "f"),
                (4, "f"),
                (5, "g"),
            ]),
            matches: vec![
                m(1, 1, 1.0),
                m(2, 2, 1.0),
                m(3, 3, 1.0),
                m(4, 4, 1.0),
                m(5, 5, 0.2),
            ],
            ..Pair::default()
        };
        assert_eq!(
            renamed(
                "FUN_00100000(a, log_line2);\nlog_line(f(), g());",
                &names(&p)
            ),
            "A::init(a, log_line2);\nlog(f(), g());"
        );
    }

    #[test]
    fn trees_pair_by_their_matches() {
        let side = |at: &[u64]| Side {
            functions: at
                .iter()
                .map(|at| Item {
                    at: *at,
                    name: String::new(),
                    symbols: Vec::new(),
                    import: None,
                    given: false,
                })
                .collect(),
            ..Side::default()
        };
        let p = Pair {
            here: side(&[0x10, 0x11, 0x12, 0x13, 0x14]),
            there: side(&[0x20, 0x21, 0x22, 0x23, 0x24]),
            matches: vec![
                m(0x11, 0x21, 0.9),
                m(0x12, 0x22, 0.3),
                m(0x13, 0x23, 0.9),
                m(0x14, 0x24, 0.9),
            ],
            ..Pair::default()
        };
        // 13's match isn't called there, 12's isn't sure
        let mut here = nodes(&[
            (0x10, 0),
            (0x11, 1),
            (0x12, 1),
            (0x13, 2),
            (0x14, 2),
            (0x90, 1),
        ]);
        let mut there = nodes(&[(0x20, 0), (0x22, 1), (0x21, 2), (0x24, 1), (0x98, 1)]);
        // an import both call
        here[5].name = "puts".into();
        there[4].name = "puts".into();
        let pairs = paired(&p, here, there);
        let c = |v: &[(u64, &str)]| -> HashMap<String, String> {
            v.iter()
                .map(|(a, c)| (format!("{a:08x}"), c.to_string()))
                .collect()
        };
        let ca = c(&[(0x10, "a\nb\nc\n"), (0x11, "x\n")]);
        let cb = c(&[(0x20, "a\nz\nc\n"), (0x21, "x\n"), (0x24, "y\n")]);
        let rows: Vec<Json> = pairs.iter().filter_map(|r| row(r, &ca, &cb)).collect();
        assert_eq!(
            rows,
            [
                json!({"name": "f10", "depth": 0, "status": "changed", "similarity": 0.667, "added": 1, "removed": 1}),
                json!({"name": "f12", "depth": 1, "status": "only here"}),
                json!({"name": "f13", "depth": 2, "status": "only here"}),
                json!({"name": "f14", "depth": 2, "status": "no C here"}),
                json!({"name": "f22", "depth": 1, "status": "only there"}),
            ]
        );
    }
}
