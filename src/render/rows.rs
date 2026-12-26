//! A line per row: compact, CSV and TSV, ids.

use std::fmt::Write as _;

use rda_common::filter::is_blank;
use serde_json::Value as Json;

use super::text::{display_into, json_str, push_number, same_keys, union_keys};

/// A field's value in a compact line: a text that would read as more than its
/// own field's (`f  size=9`, the binary's to choose) is quoted. After a bare
/// `name` a field without a key may come: two spaces in it are enough.
fn field(out: &mut String, bare: Option<&str>, v: &Json) {
    let from = out.len();
    display_into(out, v);
    let another = |part: &str| {
        let part = part.trim_start_matches(' ');
        let key = part.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        bare == Some("name")
            || part.starts_with('(')
            || (key.len() < part.len() && key.starts_with('='))
    };
    if out[from..].split("  ").skip(1).any(another) {
        let text = out.split_off(from);
        out.push_str(&Json::String(text).to_string());
    }
}

/// One line per row. Primary fields (address, name, size, value) first, in
/// that order; remaining fields as `k=v`, blank ones skipped. Rows with no
/// primary fields fall back to pure `k=v` (no key is printed twice).
/// `as_is`: all in the rows' own order, which `--fields` gave them.
pub(super) fn render_compact(rows: &[Json], as_is: bool) -> String {
    const PRIMARY: [&str; 4] = ["address", "name", "size", "value"];
    if rows.is_empty() {
        return "no results\n".into();
    }
    let mut out = String::new();
    for r in rows {
        let Json::Object(map) = r else {
            display_into(&mut out, r);
            out.push('\n');
            continue;
        };
        let mut first = true;
        let mut part = |out: &mut String| {
            if !std::mem::take(&mut first) {
                out.push_str("  ");
            }
        };
        // bare: what a row is (its address, its name) and what it holds; a
        // row that is neither (an xref's) has all keyed
        let lead = map.contains_key("address") || map.contains_key("name");
        let bare = |out: &mut String, k: &str, v: &Json| match (k, v) {
            ("size", Json::Number(n)) => {
                let _ = write!(out, "({n})");
            }
            _ => field(out, Some(k), v),
        };
        if lead && !as_is {
            for k in PRIMARY {
                if let Some(v) = map.get(k) {
                    part(&mut out);
                    bare(&mut out, k, v);
                }
            }
        }
        for (k, v) in map {
            if lead && PRIMARY.contains(&k.as_str()) {
                if as_is {
                    part(&mut out);
                    bare(&mut out, k, v);
                }
            } else if !is_blank(v) {
                part(&mut out);
                out.push_str(k);
                out.push('=');
                field(&mut out, None, v);
            }
        }
        out.push('\n');
    }
    out
}

pub(super) fn render_delimited(rows: &[Json], asked: &[String], d: char) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let keys = if asked.is_empty() {
        union_keys(rows)
    } else {
        asked.to_vec() // one that no row has too: a script counts on its place
    };
    if keys.is_empty() {
        return String::new();
    }
    let sep = d.to_string();
    let head: Vec<String> = keys.iter().map(|k| csv_text(k.clone(), d)).collect();
    let mut out = head.join(&sep);
    out.push('\n');
    let cell = |out: &mut String, v: Option<&Json>| match v {
        None => {}
        // plain text and numbers as they are (most cells)
        Some(Json::String(s)) if !s.contains([d, '"', '\n', '\r']) => out.push_str(s),
        Some(Json::Number(n)) => push_number(out, n),
        Some(v) => out.push_str(&csv_cell(v, d)),
    };
    for r in rows {
        if let Json::Object(map) = r {
            // a row with every column, in order (most): no lookups
            if same_keys(keys.iter(), map) {
                for (i, v) in map.values().enumerate() {
                    if i > 0 {
                        out.push(d);
                    }
                    cell(&mut out, Some(v));
                }
            } else {
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(d);
                    }
                    cell(&mut out, map.get(k));
                }
            }
            out.push('\n');
        }
    }
    out
}

fn csv_cell(v: &Json, d: char) -> String {
    let s = match v {
        Json::Array(a) => a
            .iter()
            .map(|x| csv_cell(x, d))
            .collect::<Vec<_>>()
            .join(";"),
        other => json_str(other),
    };
    csv_text(s, d)
}

/// RFC 4180: in quotes when it holds the delimiter, a quote or a newline,
/// the quotes in it doubled.
fn csv_text(s: String, d: char) -> String {
    if s.contains(d) || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub(super) fn render_ids(rows: &[Json]) -> String {
    let mut out = String::new();
    for r in rows {
        push_ids(&mut out, r);
    }
    out
}

/// A row's id on a line of its own: an object's, by the field that names it (of
/// a list, each item's), or the plain value.
fn push_ids(out: &mut String, row: &Json) {
    fn push_id(out: &mut String, id: &Json) {
        match id {
            Json::Object(m) => {
                let named = ["address", "name", "id"].iter().find_map(|k| m.get(*k));
                if let Some(id) = named.or_else(|| m.values().next()) {
                    push_id(out, id);
                }
            }
            Json::Array(items) => items.iter().for_each(|x| push_id(out, x)),
            id => {
                display_into(out, id);
                out.push('\n');
            }
        }
    }
    if row.is_object() {
        push_id(out, row);
    } else {
        out.push_str(&json_str(row));
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use crate::render::{Format, render, tests::fixture};
    use serde_json::json;

    #[test]
    fn csv_quotes_delimiter_quote_newline() {
        // Columns stay aligned: comma cell quoted, quote doubled, embedded
        // newline kept inside quotes, plain cell unquoted.
        let rows = vec![json!({"name": "a,b", "comment": "say \"hi\"\nsecond", "plain": "ok"})];
        let out = render(&rows, Format::Csv).unwrap();
        // Keys keep the rows' order (serde_json preserve_order).
        assert_eq!(
            out,
            "name,comment,plain\n\"a,b\",\"say \"\"hi\"\"\nsecond\",ok\n"
        );
        // TSV: tabs also force quoting.
        let rows = vec![json!({"a": "x\ty", "b": "plain"})];
        let out = render(&rows, Format::Tsv).unwrap();
        let line = out.lines().nth(1).unwrap();
        assert_eq!(line, "\"x\ty\"\tplain");
        // a script's own column names too
        let out = render(&[json!({"a,b": 1, "c\"d": 2})], Format::Csv).unwrap();
        assert_eq!(out, "\"a,b\",\"c\"\"d\"\n1,2\n");
    }

    #[test]
    fn compact_skips_blank_values() {
        let out = render(
            &[json!({"address": "00401000", "name": "main", "tags": [], "refs": 2})],
            Format::Compact,
        )
        .unwrap();
        assert_eq!(out, "00401000  main  refs=2\n");
    }

    #[test]
    fn compact_text_reads_as_one_field() {
        let shown = |name: &str| {
            let row = json!({"address": "00401000", "name": name, "refs": name});
            render(&[row], Format::Compact).unwrap()
        };
        assert_eq!(shown("a b = c"), "00401000  a b = c  refs=a b = c\n");
        // only behind a name comes a field without a key
        let one = "00401000  \"h  00401000\"  refs=h  00401000\n";
        assert_eq!(shown("h  00401000"), one);
        for name in ["f  size=9", "f   (12)", "f    loc=main"] {
            let line = format!("00401000  \"{name}\"  refs=\"{name}\"\n");
            assert_eq!(shown(name), line);
        }
    }

    #[test]
    fn csv_joins_arrays_with_semicolon() {
        let out = render(&fixture(), Format::Csv).unwrap();
        assert!(out.contains("entry;auth"), "{out}");
        assert!(!out.contains("\"tags\""), "header present? {out}");
    }

    #[test]
    fn compact_primary_fields_first() {
        let out = render(
            &[json!({"name": "main", "address": "00401000", "size": 78})],
            Format::Compact,
        )
        .unwrap();
        assert!(out.starts_with("00401000  main  (78)"), "{out}");
    }

    #[test]
    fn ids_are_one_a_line() {
        let rows = [
            json!({"name": "f", "tags": ["a", "b"]}),
            json!({"tags": ["c\nd", "e"]}),
        ];
        assert_eq!(render(&rows, Format::Ids).unwrap(), "f\nc\\nd\ne\n");
        assert_eq!(render(&[json!({"tags": []})], Format::Ids).unwrap(), "");
    }

    #[test]
    fn an_id_a_line() {
        let rows = [
            json!({"size": 1, "id": 7, "name": "n"}),
            json!({"size": 1, "id": 7}),
            json!({"refs": [{"loc": "f+4", "address": "00401000"}, "x\ny", ["z"]], "size": 1}),
            json!({"inside": []}),
            json!({}),
            json!("a\tb"),
            json!([1, "b"]),
        ];
        assert_eq!(
            render(&rows, Format::Ids).unwrap(),
            "n\n7\n00401000\nx\\ny\nz\na\tb\n[1, b]\n"
        );
    }
}
