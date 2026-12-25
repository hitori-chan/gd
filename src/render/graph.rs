//! Call graphs: nested callers and callees, Graphviz DOT.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;

use super::text::push_escaped;
use crate::error::{Error, Result};

/// Call tree. Two shapes: `nodes`+`edges` envelope (cg dot) or flat
/// rows with `depth` (callers/callees). Empty → `no results`; non-graph
/// data is an error (tree only makes sense for graphs).
pub(super) fn render_tree(rows: &[Json]) -> Result<String> {
    if rows.is_empty() {
        return Ok("no results\n".into());
    }
    if let Some(first) = rows.first()
        && let (Some(nodes), Some(edges)) = (
            first.get("nodes").and_then(|v| v.as_array()),
            first.get("edges").and_then(|v| v.as_array()),
        )
    {
        return Ok(render_call_graph(nodes, edges));
    }
    if rows.iter().any(|r| r.get("depth").is_some()) {
        return Ok(render_levels(rows));
    }
    Err(Error::Format(
        "format 'tree' requires call graph data (cg callers, callees, dot)".into(),
    ))
}

/// Callers or callees, each under the function it was reached from
/// (`parent`; a first-level row has none).
fn render_levels(rows: &[Json]) -> String {
    let text = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).map(str::to_string);
    let mut under: BTreeMap<Option<String>, Vec<&Json>> = BTreeMap::new();
    for r in rows {
        under.entry(text(r, "parent")).or_default().push(r);
    }
    // A parent a filter took out: its rows stay, at the top.
    let names: BTreeSet<_> = rows.iter().filter_map(|r| text(r, "name")).collect();
    let mut todo: Vec<(&Json, usize)> = Vec::new();
    for r in rows.iter().rev() {
        if text(r, "parent").is_none_or(|p| !names.contains(&p)) {
            todo.push((r, 0));
        }
    }
    let mut out = String::new();
    while let Some((r, depth)) = todo.pop() {
        let name = text(r, "name").unwrap_or_else(|| "?".into());
        out.push_str(&"  ".repeat(depth));
        push_escaped(&mut out, &name);
        if let Some(a) = text(r, "address") {
            out.push_str(&format!(" ({a})"));
        }
        if let Some(site) = text(r, "call_site") {
            out.push_str(&format!("  at {site}"));
        }
        for flag in ["virtual", "maybe"] {
            if r.get(flag).and_then(Json::as_bool) == Some(true) {
                out.push_str(&format!("  {flag}"));
            }
        }
        out.push('\n');
        for c in under.remove(&Some(name)).into_iter().flatten().rev() {
            todo.push((c, depth + 1));
        }
    }
    out
}

fn render_call_graph(nodes: &[Json], edges: &[Json]) -> String {
    let mut name_by_id: BTreeMap<String, String> = BTreeMap::new();
    for n in nodes {
        if let (Some(id), Some(name)) = (
            n.get("id").and_then(|v| v.as_str()),
            n.get("name").and_then(|v| v.as_str()),
        ) {
            name_by_id.insert(id.to_string(), name.to_string());
        }
    }
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_parent: BTreeSet<String> = BTreeSet::new();
    for e in edges {
        if let (Some(from), Some(to)) = (
            e.get("from").and_then(|v| v.as_str()),
            e.get("to").and_then(|v| v.as_str()),
        ) {
            children
                .entry(from.to_string())
                .or_default()
                .push(to.to_string());
            has_parent.insert(to.to_string());
        }
    }
    for v in children.values_mut() {
        v.sort();
    }
    let mut out = String::new();
    let mut printed: BTreeSet<String> = BTreeSet::new();
    // The roots, then what none of them leads to: cycles, and what was too
    // deep.
    let (inner, roots): (Vec<_>, Vec<_>) = name_by_id
        .iter()
        .partition(|(id, _)| has_parent.contains(*id));
    for (id, name) in roots.into_iter().chain(inner) {
        if !printed.contains(id) {
            render_node(id, name, &name_by_id, &children, &mut printed, &mut out, 0);
        }
    }
    out
}

/// The deepest a node is printed under its callers.
const DEEPEST: usize = 128;

/// One node and its callees, which are under it once: a node printed
/// elsewhere (a cycle, a callee shared, one too deep here) is `name (…)`,
/// so output stays linear in the graph size.
fn render_node(
    id: &str,
    name: &str,
    names: &BTreeMap<String, String>,
    children: &BTreeMap<String, Vec<String>>,
    printed: &mut BTreeSet<String>,
    out: &mut String,
    depth: usize,
) {
    let callees = children.get(id).map_or(&[][..], Vec::as_slice);
    let elsewhere = depth == DEEPEST && !callees.is_empty() || !printed.insert(id.to_string());
    out.push_str(&"  ".repeat(depth));
    push_escaped(out, name);
    out.push_str(if elsewhere { " (…)\n" } else { "\n" });
    if elsewhere {
        return;
    }
    for child in callees {
        if let Some(cn) = names.get(child) {
            render_node(child, cn, names, children, printed, out, depth + 1);
        }
    }
}

/// Graphviz DOT for a `graph_calls` object (`nodes[{id,name}]`,
/// `edges[{from,to}]`). Labels are escaped; ids are addresses.
#[must_use]
pub fn render_dot(graph: &Json) -> String {
    use std::fmt::Write;
    let field = |v: &Json, k: &str| {
        let mut text = String::new();
        push_escaped(&mut text, v.get(k).and_then(Json::as_str).unwrap_or(""));
        text.replace('\\', "\\\\").replace('"', "\\\"")
    };
    let mut out = String::from("digraph calls {\n  node [shape=box];\n");
    for n in graph
        .get("nodes")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let _ = writeln!(
            out,
            "  \"{}\" [label=\"{}\"];",
            field(n, "id"),
            field(n, "name")
        );
    }
    for e in graph
        .get("edges")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
    {
        let _ = writeln!(out, "  \"{}\" -> \"{}\";", field(e, "from"), field(e, "to"));
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{Format, render};
    use serde_json::json;

    #[test]
    fn tree_rejects_non_graph() {
        let only_fn = vec![json!({"name": "main", "address": "00401000"})];
        let err = render(&only_fn, Format::Tree).unwrap_err();
        assert!(matches!(err, Error::Format(_)));
    }

    #[test]
    fn tree_graph_calls_cycle_guard() {
        let rows = vec![json!({
            "nodes": [
                {"id": "a", "name": "main"},
                {"id": "b", "name": "loop_fn"}
            ],
            "edges": [
                {"from": "a", "to": "b"},
                {"from": "b", "to": "a"}
            ]
        })];
        let out = render(&rows, Format::Tree).unwrap();
        assert!(out.contains("main"));
        assert!(out.contains("(…)"), "cycle marker missing:\n{out}");
    }

    /// `f0`, `f1` and on, by their calls.
    fn calls(functions: usize, edges: &[(usize, usize)]) -> String {
        let id = |i: usize| format!("{i:04}");
        let graph = json!({
            "nodes": (0..functions)
                .map(|i| json!({"id": id(i), "name": format!("f{i}")}))
                .collect::<Vec<_>>(),
            "edges": edges
                .iter()
                .map(|&(from, to)| json!({"from": id(from), "to": id(to)}))
                .collect::<Vec<_>>(),
        });
        render(&[graph], Format::Tree).unwrap()
    }

    #[test]
    fn tree_has_every_function() {
        // two that call each other alone, one that calls itself
        assert_eq!(
            calls(5, &[(0, 1), (2, 3), (3, 2), (4, 4)]),
            "f0\n  f1\nf2\n  f3\n    f2 (…)\nf4\n  f4 (…)\n"
        );
        let chain: Vec<_> = (0..299).map(|i| (i, i + 1)).collect();
        let out = calls(300, &chain);
        for i in 0..300 {
            let shown = out.lines().filter(|l| l.trim_start() == format!("f{i}"));
            assert_eq!(shown.count(), 1, "f{i} in\n{out}");
        }
        let cut: Vec<&str> = out.lines().filter(|l| l.ends_with(" (…)")).collect();
        assert_eq!(
            cut,
            [
                format!("{}f128 (…)", "  ".repeat(DEEPEST)),
                format!("{}f256 (…)", "  ".repeat(DEEPEST))
            ]
        );
        // the deepest that calls nothing is no cut
        assert!(!calls(129, &chain[..128]).contains('…'));
    }

    #[test]
    fn tree_expands_a_shared_callee_once() {
        let graph = json!({
            "nodes": [{"id": "1", "name": "main"}, {"id": "2", "name": "a"}, {"id": "3", "name": "b"},
                      {"id": "4", "name": "leaf"}, {"id": "5", "name": "deep"}],
            "edges": [{"from": "1", "to": "2"}, {"from": "1", "to": "3"}, {"from": "2", "to": "4"},
                      {"from": "3", "to": "4"}, {"from": "4", "to": "5"}]
        });
        let out = render(&[graph], Format::Tree).unwrap();
        assert_eq!(out.matches("deep").count(), 1, "{out}");
        assert!(out.contains("leaf (…)"), "{out}");
    }

    #[test]
    fn tree_nests_under_the_parent() {
        // By level, as the bridge walks: a second level goes under its own.
        let rows = vec![
            json!({"name": "a", "address": "10", "call_site": "11", "depth": 1}),
            json!({"name": "b", "address": "20", "depth": 1, "virtual": true}),
            json!({"name": "c", "address": "30", "depth": 2, "parent": "a"}),
            json!({"name": "d", "address": "40", "depth": 2, "parent": "gone"}),
        ];
        assert_eq!(
            render(&rows, Format::Tree).unwrap(),
            "a (10)  at 11\n  c (30)\nb (20)  virtual\nd (40)\n"
        );
    }

    #[test]
    fn a_name_holds_nothing_a_terminal_obeys() {
        // as Objective-C's metadata may have a selector
        let name = "say\u{9b}2J\u{7f}\n:";
        let shown = r"say\x9b2J\x7f\n:";
        let graph = json!({"nodes": [{"id": "1", "name": name}], "edges": []});
        let label = format!(r#"  "1" [label="{}"];"#, shown.replace('\\', r"\\"));
        assert_eq!(render_dot(&graph).lines().nth(2), Some(label.as_str()));
        let tree = |row: Json| render(&[row], Format::Tree).unwrap();
        assert_eq!(tree(graph), format!("{shown}\n"));
        let caller = json!({"name": name, "address": "10", "depth": 1});
        assert_eq!(tree(caller), format!("{shown} (10)\n"));
    }

    #[test]
    fn dot_escapes_labels() {
        let g = json!({"nodes": [{"id": "001", "name": "op\"q\\"}, {"id": "002", "name": "b"}],
                       "edges": [{"from": "001", "to": "002"}]});
        let d = render_dot(&g);
        assert!(d.starts_with("digraph calls {"), "{d}");
        assert!(d.contains("\"001\" [label=\"op\\\"q\\\\\"];"), "{d}");
        assert!(d.contains("\"001\" -> \"002\";"), "{d}");
    }
}
