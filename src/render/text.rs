//! Values as text: numbers, strings, terminal controls, widths.

use std::borrow::Cow;
use std::fmt::Write as _;

use serde_json::Value as Json;

/// Column set: union of keys in first-seen order (heterogeneous rows keep
/// all columns).
pub(super) fn union_keys(rows: &[Json]) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut last: Option<&serde_json::Map<String, Json>> = None;
    for r in rows {
        if let Json::Object(map) = r {
            // most rows have the fields of the one before: nothing to hash
            if last.is_some_and(|l| same_keys(l.keys(), map)) {
                continue;
            }
            for k in map.keys() {
                if seen.insert(k.as_str()) {
                    keys.push(k.clone());
                }
            }
            last = Some(map);
        }
    }
    keys
}

/// `map` has these keys, in this order, and no others.
pub(super) fn same_keys<'a>(
    keys: impl ExactSizeIterator<Item = &'a String>,
    map: &serde_json::Map<String, Json>,
) -> bool {
    keys.len() == map.len() && keys.eq(map.keys())
}

/// `n` spaces appended to `out`.
pub(super) fn push_spaces(out: &mut String, mut n: usize) {
    const SPACES: &str = "                                                                ";
    while n > 0 {
        let k = n.min(SPACES.len());
        out.push_str(&SPACES[..k]);
        n -= k;
    }
}

/// A value as plain text, for a cell; a list reads `[a, b]`.
pub(super) fn json_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Array(items) => {
            let items: Vec<String> = items.iter().map(json_str).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

/// Make text safe for a terminal: control characters (ESC, newlines, C1,
/// DEL…), and what turns the text behind it round (U+202E and its like),
/// from binary-derived strings are shown as escapes instead of being
/// interpreted — a hostile binary must not drive the user's terminal, and a
/// newline must not break a table row.
pub(super) fn escape_controls(s: String) -> String {
    if !has_control(&s) {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 8);
    push_escaped(&mut out, &s);
    out
}

/// `text` without what a terminal obeys: a message, or C with a comment of
/// the binary's words. Its lines and tabs stay.
#[must_use]
pub fn printable(text: &str) -> Cow<'_, str> {
    if !has_control(text) || !text.contains(|c| obeyed(c) && !matches!(c, '\n' | '\t')) {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for part in text.split_inclusive(['\n', '\t']) {
        let kept = part.trim_end_matches(['\n', '\t']);
        push_escaped(&mut out, kept);
        out.push_str(&part[kept.len()..]);
    }
    out.into()
}

/// A message as `printable` has it, its further lines indented, all by as
/// much: a file's name with a line break in it starts no line that reads as
/// gd's.
#[must_use]
pub fn message(text: &str) -> String {
    let text = printable(text);
    let flush = |l: &str| !l.is_empty() && !l.starts_with(' ');
    if !text.lines().skip(1).any(flush) {
        return text.into_owned();
    }
    let mut out = String::new();
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push_str(if line.is_empty() { "\n" } else { "\n  " });
        }
        out.push_str(line);
    }
    out
}

/// A terminal does something at `c`: a control character (C0, DEL, C1), or
/// one that sets the direction of the text behind it.
fn obeyed(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `s` holds a character that is `obeyed`. Every cell goes through this: the
/// bytes are read 16 at a time, without an early exit, so the compiler makes
/// SIMD compares of them; only text with a byte that may start one (below
/// 0x20, 0x7F, or the lead bytes 0xC2, also Latin-1 letters', and 0xE2, also
/// dashes') is read char by char.
fn has_control(s: &str) -> bool {
    let suspect = |b: u8| (b < 0x20) | (b == 0x7f) | (b == 0xc2) | (b == 0xe2);
    let (chunks, rest) = s.as_bytes().as_chunks::<16>();
    let maybe = chunks
        .iter()
        .any(|c| c.iter().fold(false, |any, &b| any | suspect(b)))
        || rest.iter().any(|&b| suspect(b));
    maybe && s.chars().any(obeyed)
}

/// `s` appended to `out`, its control characters escaped
/// (`escape_controls`).
pub(super) fn push_escaped(out: &mut String, s: &str) {
    if !has_control(s) {
        out.push_str(s);
        return;
    }
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if obeyed(c) => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
}

/// `s` on one line, without what a terminal obeys.
#[must_use]
pub fn cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_escaped(&mut out, s);
    out
}

/// Cell text for human (terminal) formats; a list reads `a, b`; an object,
/// by what names it (`loc`, `name` or `address`: a reference reads
/// `main+0x1c`), else as `k=v` pairs.
pub(super) fn display(v: &Json) -> String {
    let mut s = String::new();
    display_into(&mut s, v);
    s
}

/// A JSON number as serde_json prints it; integers without `fmt`.
pub(super) fn push_number(out: &mut String, n: &serde_json::Number) {
    if let Some(u) = n.as_u64() {
        out.push_str(u.format_into(&mut core::fmt::NumBuffer::new()));
    } else if let Some(i) = n.as_i64() {
        out.push_str(i.format_into(&mut core::fmt::NumBuffer::new()));
    } else {
        let _ = write!(out, "{n}");
    }
}

/// `display`, appended to `out`.
pub(super) fn display_into(out: &mut String, v: &Json) {
    match v {
        Json::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                display_into(out, x);
            }
        }
        Json::Object(m) => {
            if let Some(v) = ["loc", "name", "address"]
                .iter()
                .find_map(|k| m.get(*k).filter(|v| !is_blank(v)))
            {
                display_into(out, v);
                return;
            }
            for (i, (k, v)) in m.iter().filter(|(_, v)| !is_blank(v)).enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(k);
                out.push('=');
                display_into(out, v);
            }
        }
        Json::String(s) => push_escaped(out, s),
        Json::Number(n) => push_number(out, n),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Null => out.push_str("null"),
    }
}

/// Nothing worth a cell.
pub(crate) fn is_blank(v: &Json) -> bool {
    match v {
        Json::Null => true,
        Json::String(s) => s.is_empty(),
        Json::Array(a) => a.is_empty(),
        Json::Object(m) => m.is_empty(),
        _ => false,
    }
}

/// Display width (chars, not bytes, so non-ASCII text aligns).
pub(super) fn width(s: &str) -> usize {
    s.chars().count()
}

/// `s` cut to `w` columns, the cut marked with `…`.
pub(super) fn clip(s: &str, w: usize) -> String {
    if width(s) <= w {
        return s.to_string();
    }
    let mut out: String = s.chars().take(w.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_message_keeps_its_lines_alone() {
        for (text, shown) in [
            ("a\tb\n\n", "a\tb\n\n"),
            ("/* \x1b[2J */\n\tx\r\n", "/* \\x1b[2J */\n\tx\\r\n"),
            ("caf\u{e9} \u{9b}31m", "caf\u{e9} \\x9b31m"),
            (
                "a \u{2014} b \u{202e}c\u{2069}",
                "a \u{2014} b \\u202ec\\u2069",
            ),
        ] {
            assert_eq!(printable(text), shown);
        }
    }

    #[test]
    fn a_name_starts_no_line_of_a_message() {
        let text = "opening x\n[gd] it is signed\x1b[2K";
        assert_eq!(message(text), "opening x\n  [gd] it is signed\\x1b[2K");
        // what stands under what stays there: a compiler's caret
        assert_eq!(message("a:\nb(c);\n  ^\n\n"), "a:\n  b(c);\n    ^\n\n");
        assert_eq!(message("a:\n  b\n"), "a:\n  b\n");
    }

    #[test]
    fn values_as_plain_text() {
        for (v, text, blank) in [
            (json!(null), "null", true),
            (json!(""), "", true),
            (json!([]), "[]", true),
            (json!({}), "{}", true),
            (json!(false), "false", false),
            (json!(0), "0", false),
            (json!("a \"b\""), "a \"b\"", false),
            (json!([1, "a", ["b", null]]), "[1, a, [b, null]]", false),
            (json!({"a": ["b"]}), r#"{"a":["b"]}"#, false),
        ] {
            assert_eq!((json_str(&v).as_str(), is_blank(&v)), (text, blank));
        }
    }
}
